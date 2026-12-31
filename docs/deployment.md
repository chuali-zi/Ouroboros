# Ouroboros v5.2.0 构建、配置与生产部署指南

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档提供 **Ouroboros v5.2.0** **5 枚零依赖二进制**（全线统一 **`v5.2.0`**：`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`）的离线构建与多架构可复现发版、全量 CLI 参数契约（含 **Edge `-auto-divert-burst`/`-auto-divert-window`/`-auto-divert-ttl`**、**Bridge `drift`**、**Sim `-secrets-plane`**、`-ldap-listen`、`-memcached-listen`、`-mysql-listen`、`ouroboros doctor`、`-tls-listen`/`-tls-cert`/`-tls-key`、`-log-max-bytes`/`-log-max-backups`、`-smtp-listen`、Edge 原生 TLS 与多诱饵 `-decoy` 池、Forge 5 格式与 `diff`、Bridge `-nodes` 与 8 项 `preflight`）、`config/default.json` 与 **4 套行业预设场景（`config/presets/`）**规范，以及 `deploy/` 生产编排套件、Console UI v5.2（**16 格 4×4 态势条**）、OpenMetrics（`/control/metrics` **60 族 66 序列** & `/edge/metrics` **17 族 17 序列**，共 **77 族 / 83 序列**）、**30 条 Prometheus 告警**、OCSF `2004`（**`v5.2.0`**）与带退避重试的 Signed Webhook v2 运维实践。

> **100% 向后兼容承诺（`v1.0 / v2.0 / v2.5 / v3.0 / v3.1 / v3.2 / v3.3 / v4.0 / v4.1 / v4.2 / v5.0 / v5.1 -> v5.2.0`）**：升级至 `v5.2.0` 无需修改既有 `scenario.json`、`/control/snapshot` 或 `/edge/stats` 消费方、单 `-decoy` 启动脚本、既有 `ouroboros-bridge` 4 产物目录或 `GET /mcp`（无 `Accept: text/event-stream` 仍返 `405 Allow: POST`）；Edge `-auto-divert-burst`（`0`）、`-tarpit-*`（`0`）及 Core 各协议可选端口（`-ldap-listen`、`-memcached-listen`、`-mysql-listen`、`-tls-listen`、`-log-max-bytes`、`-ssh-listen`、`-redis-listen`、`-pg-listen`、`-dns-listen`、`-smtp-listen`、`-fed-*`）默认均关闭。

---

## 1. 源码构建与多架构可复现发版（5 枚纯标准库零依赖二进制）

```bash
# 方式 A：本地快速构建全部 5 枚二进制（要求 Go 1.22+，零外部依赖）
go build -trimpath -o ouroboros        ./cmd/ouroboros
go build -trimpath -o ouroboros-bridge ./cmd/ouroboros-bridge
go build -trimpath -o ouroboros-edge   ./cmd/ouroboros-edge
go build -trimpath -o ouroboros-forge  ./cmd/ouroboros-forge
go build -trimpath -o ouroboros-sim    ./cmd/ouroboros-sim

# 方式 B：一键多架构可复现静态发版（默认 VERSION=v5.2.0, linux/amd64, linux/arm64, darwin/arm64 + SHA256SUMS.txt）
./deploy/scripts/build-release.sh

# 或仅构建单架构并校验 SHA-256 清单
TARGETS="linux/amd64" OUT_DIR="dist/v5.2.0-linux" ./deploy/scripts/build-release.sh
(cd dist/v5.2.0-linux && sha256sum -c SHA256SUMS.txt)
```

验证构建结果：

```bash
./ouroboros version
./ouroboros-bridge version
./ouroboros-edge version
./ouroboros-forge version
./ouroboros-sim version
# 全部 5 枚二进制统一输出：v5.2.0 <go-version> <os>/<arch>
```

---

## 2. 完整 CLI 参考

### 2.1 `ouroboros` 主引擎子命令总览

`ouroboros` 提供 **6 个**子命令：`serve`、`check`、`doctor`、`forensics`、`demo`、`version`。

| 子命令 | 用途 | 示例 |
|---|---|---|
| `ouroboros version` | 输出版本号（`v5.2.0`）、Go 编译器版本与目标平台 | `ouroboros version` |
| `ouroboros demo [-out observation.html]` | 运行零套接字 **16 步**多 Worker（含 MCP）确定性回放并生成自包含离线 HTML（`O_CREATE\|O_EXCL` 防误覆盖） | `ouroboros demo -out report.html` |
| `ouroboros check [flags]` | 编译并校验内置、行业预设或自定义 `-scenario` 配置、纪元轮转与全部引擎限额/日志轮转参数 | `ouroboros check -scenario config/presets/finops-gateway.json -epoch-interval 1h -epoch-grace 2 -log ./telemetry.jsonl -log-format ocsf -log-max-bytes 52428800 -log-max-backups 5` |
| `ouroboros doctor [flags]` | 执行固定 7 项部署安全与 OpSec 审计（默认核验 **60 族** OpenMetrics，`-scenario`, `-key-file`, `-fed-key-file`, `-tls-cert`, `-tls-key`, `-plan`, `-dir`, `-live-console`, `-json`），退出码 `0`/`1`/`2` | `ouroboros doctor -scenario config/presets/k8s-platform-ops.json -key-file /etc/ouroboros/console.key -live-console http://127.0.0.1:8081 -json` |
| `ouroboros serve [flags]` | 启动对外 HTTP/云密钥面 C6/Docker OCI C5/WebSocket/MCP SSE/AI 网关/迷宫诱捕面、可选原生 TLS JA4、可选 SSH/Redis/PG/MySQL v10/LDAPv3/Memcached/SMTP/UDP DNS、可选多节点 HMAC 联邦与 Console UI v5.2 回环台 | `ouroboros serve -listen 127.0.0.1:8080 -tls-listen 127.0.0.1:8443 -ldap-listen 127.0.0.1:3890 -memcached-listen 127.0.0.1:11211 -console 127.0.0.1:8081` |
| `ouroboros forensics [flags]` | 离线流式分析 native JSONL 或 OCSF `2004` 日志、执行全部 **13 项** MITRE ATT&CK（含 `T1555.006`、`T1087.002` 与 `T1610`）映射 + 全协议聚合并导出 4 种确定性报告（退出码 `0`/`1`/`2`） | `ouroboros forensics -in /var/log/ouroboros/events.jsonl -format markdown -out ./report.md` |

### 2.2 `check` 与 `serve` 共享参数契约

| 参数 | 类型 | 默认值 | 有效范围 / 约束 | 说明 |
|---|---|---|---|---|
| `-scenario` | `string` | `""` | 普通文件，≤ `32 KiB`（拒符号链接） | 自定义或行业预设场景路径；留空使用内嵌 `config/default.json` |
| `-campaigns` | `int` | `256` | `1..4096` | 内存中最大活跃战役数 |
| `-max-depth` | `int` | `64` | `4..1024` | 因果深度达到阈值后执行平滑周期滚动，永不返回 `429` |
| `-events` | `int` | `2048` | `64..16384` | 内存事件环形缓冲区容量 |
| `-idle` / `-lifetime` | `int` | `900` / `7200` | `1..86400`（秒） | 单战役空闲过期与绝对生命周期上限 |
| `-delay-min` / `-delay-max` | `time.Duration` | `0` / `0` | `0..10s` / `min..15s` | 两阶段锁外 Tarpit 与 SSH/Redis/PG/MySQL/LDAPv3/Memcached/SMTP 渐进延迟上下限 |
| `-epoch-interval` / `-epoch-grace` | `Duration` / `int` | `0` / `2` | `0` 或 `1m..24h` / `1..6` | `EpochWindow` 动态目标前缀与 `/api/e<6hex>/...` 轮转周期与宽限槽 |
| `-trust-proxy` | `bool` | `false` | `true` / `false` | 是否信任反代注入的 `X-Forwarded-For`/`X-Real-IP`（直连公网必须 `false`） |
| `-log` / `-log-format` | `string` | `""` / `"jsonl"` | 路径或 `"-"`；`"jsonl"` \| `"ocsf"` | 异步遥测日志落盘（`0600`）与 OCSF `2004`（**`v5.2.0`** + `unmapped.ja4`）输出 |
| `-log-max-bytes` | `int64` | `0`（关闭） | `>= 0`；`> 0` 时要求文件型 `-log`（禁空/`"-"`，否则退出码 `2`） | 24/7 有界日志单文件字节上限；超限在单后台协程原子轮转（`Lstat` 拒符号链接、`0600` `O_EXCL`） |
| `-log-max-backups` | `int` | `3` | `0..16`（启用轮转且为 `0` 时自动归一化为 `3`） | 保留的历史轮转备份文件个数（`.1`..`.N`），联动 `#53 ouroboros_sink_log_rotations_total` |
| `-webhook` / `-webhook-secret` | `string` | `""` | `http(s)://` URL + HMAC 密钥 | 异步 Signed Webhook v2（网络错/`5xx` 重试 `50ms`/`150ms` 最多 2 次，受 `stopCtx` 控制不阻停机） |

### 2.3 `serve` 专属参数契约

| 参数 | 类型 | 默认值 | 有效范围 / 约束 | 说明 |
|---|---|---|---|---|
| `-listen` | `string` | `"127.0.0.1:8080"` | 合法数字 `IP:port` 或 `:port` | 对外 HTTP/云密钥面 C6 (Vault/Consul/etcd)/Docker OCI C5/WebSocket/MCP SSE、合成 AI 网关/RAG、云原生与深度 Git/S3 迷宫诱捕面 |
| `-tls-listen` | `string` | `""`（关闭） | 合法数字 `IP:port` / `:port` | 可选原生 HTTPS/WSS + 被动 TLS ClientHello JA4 诱捕监听（如 `0.0.0.0:8443`）；启动打印 `TLS Decoy: https://<addr>/ (<mode>, JA4 enabled)` |
| `-tls-cert` / `-tls-key` | `string` | `""`（临时证书） | 必须成对且配合 `-tls-listen`（否则退出 `2`）；均拒符号链接且 `<= 256 KiB`；私钥非 Windows 下严格 `0600` | 可选 PEM 证书与私钥；缺省自动调用 `tlsfp.GenerateEphemeralCert(w.Domain(), w.Hosts())` 生成 24h ECDSA P-256 零 OpSec 泄露证书 |
| `-ssh-listen` | `string` | `""`（关闭） | 合法数字 `IP:port` / `:port` | 可选 RFC 4253 SSH Banner + MD5 HASSH 诱捕器 |
| `-redis-listen` | `string` | `""`（关闭） | 合法数字 `IP:port` / `:port` | 可选纯 Go Redis RESP2/RESP3 诱捕器（`ChannelRedis = 16`） |
| `-pg-listen` | `string` | `""`（关闭） | 合法数字 `IP:port` / `:port` | 可选纯 Go PostgreSQL v3.0 线缆诱捕器（`ChannelPostgres = 17`、写拒绝 `42501`） |
| `-mysql-listen` | `string` | `""`（关闭） | 合法数字 `IP:port` / `:port` | 可选纯 Go MySQL Protocol v10 线缆诱捕器（`ChannelMySQL = 24`、11 类写操作/CTE/`INTO OUTFILE` 拒 `1142 42000`） |
| `-ldap-listen` | `string` | `""`（关闭） | 合法数字 `IP:port` / `:port` | 可选纯 Go RFC 4511 LDAPv3 ASN.1 BER 企业目录诱捕器（`ChannelLDAP = 26`、写拒 `50`、StartTLS 返 `52`） |
| `-memcached-listen` | `string` | `""`（关闭） | 合法数字 `IP:port` / `:port` | 可选纯 Go Memcached ASCII 文本协议缓存诱捕器（`ChannelMemcached = 27`、`16 KiB` 纯内存黑洞与 `ClientTag` 隔离） |
| `-smtp-listen` | `string` | `""`（关闭） | 合法数字 `IP:port` / `:port` | 可选纯 Go RFC 5321/4954 ESMTP/SMTP 凭据诱捕与 `32 KiB` 零外发黑洞（`ChannelSMTP = 22`） |
| `-dns-listen` | `string` | `""`（关闭） | 合法数字 UDP `IP:port` / `:port` | 可选纯 Go RFC 1035 UDP DNS 外带金丝雀（`ChannelDNS = 18`） |
| `-fed-listen` / `-fed-peers` / `-fed-key-file` / `-node-id` | `string` | `""`（关闭） | 私有私网地址 / 最多 32 对等 URL / `0600` 密钥文件（`32..128 B`） | 可选多节点 HMAC 威胁裁决联邦网（可由 `ouroboros-bridge compile -nodes` 生成拓扑清单） |
| `-console` / `-key-file` | `string` | `"127.0.0.1:8081"` / `""` | 数字回环地址或 `"off"`；`0600` 普通文件 | 回环观测台 **Console UI v5.2（16 格 4×4 态势条）**、10 控制面接口与 **60 族 OpenMetrics** |

### 2.4 `ouroboros doctor`、`ouroboros-forge`、`ouroboros-edge`、`ouroboros-bridge` 与 `ouroboros-sim` 运维速查

```bash
# 0. ouroboros doctor (v5.2.0)：上线前与运行期 7 项安全自检（默认 60 族，退出码 0=通过/warn, 1=fail, 2=参数非法）
./ouroboros doctor \
  -scenario config/presets/k8s-platform-ops.json \
  -key-file /etc/ouroboros/console.key \
  -fed-key-file /etc/ouroboros/fed.key \
  -tls-cert /etc/ouroboros/tls.crt -tls-key /etc/ouroboros/tls.key \
  -plan ./out/defense/defense-plan.json \
  -dir ./out/defense \
  -live-console http://127.0.0.1:8081 -json

# 1. ouroboros-forge v5.2.0：5 格式编译（含 HAR 1.2 零密钥剥离 / Access Log）与语义 diff（退出码 0/1/2）
./ouroboros-forge compile -input ./capture.har -domain corp-ops.internal -enable-org-mesh -out ./out/scenario-new.json
./ouroboros-forge diff -old ./out/scenario-old.json -new ./out/scenario-new.json -json

# 2. ouroboros-bridge v5.2.0：治理退场 + -nodes 联邦拓扑 + 8 项 preflight + drift 漂移 CI 审计 + diff/feedback
./ouroboros-bridge compile -bundle ./team-run-1.bundle.json -report ./team-run-1.defense-report.json \
  -governance ./team-run-1.governance.json -nodes dmz-node-a,dmz-node-b,dmz-node-c -out ./out/defense
./ouroboros-bridge preflight -dir ./out/defense -governance ./team-run-1.governance.json
./ouroboros-bridge drift -plan ./out/defense/defense-plan.json -scenario ./out/defense/scenario.json -governance ./team-run-1.governance.json -json
./ouroboros-bridge diff -old ./out/defense-prev -new ./out/defense -retire-out ./team-run-1.governance.json -json
./ouroboros-bridge feedback -log /var/log/ouroboros/telemetry.jsonl -governance ./team-run-1.governance.json -plan ./out/defense/defense-plan.json -out ./out/feedback

# 3. ouroboros-edge v5.2.0：Per-IP 突发自动分流 + 原生 HTTPS + 多诱饵一致哈希池 + Tarpit + 17 族指标
DECOY_POOL=$(jq -r '.edge_decoy_pool' ./out/defense/federation-mesh.json)
./ouroboros-edge check -plan ./out/defense -allowlist "127.0.0.1/32,10.0.0.0/8"
./ouroboros-edge serve -listen 0.0.0.0:8000 -tls-listen 0.0.0.0:8443 \
  -tls-cert /etc/ouroboros/tls.crt -tls-key /etc/ouroboros/tls.key \
  -origin http://127.0.0.1:9000 -decoy "${DECOY_POOL}" \
  -plan ./out/defense -console http://127.0.0.1:8081 -key-file /etc/ouroboros/console.key \
  -tarpit-min 200ms -tarpit-max 1200ms \
  -auto-divert-burst 60 -auto-divert-window 10s -auto-divert-ttl 60s \
  -admin 127.0.0.1:8001

# 4. ouroboros-sim v5.2.0：全栈 18 项专项 CI 回归门禁（含 -secrets-plane 与 -baseline-out / -compare 回归闸门）
./ouroboros-sim -scenario config/presets/finops-gateway.json -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -mysql -ldap -memcached -dns -labyrinth -ai-gateway -federation -smtp -tls -ws -container -secrets-plane \
  -baseline-out ./sim-baseline.json -json
./ouroboros-sim -scenario config/presets/finops-gateway.json -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -mysql -ldap -memcached -dns -labyrinth -ai-gateway -federation -smtp -tls -ws -container -secrets-plane \
  -compare ./sim-baseline.json -max-regression-pct 40.0 -json
```

---

## 3. 场景配置契约（`config/default.json`、4 套行业预设与 `safejson`）

`config/default.go` 嵌入 `config/default.json`（`v1.0..v5.1` 场景在 `v5.2.0` 下 100% 向后兼容）；`config/presets/` 内置 4 套 `< 4 KiB` OpSec 零泄露行业预设（`finops-gateway.json`、`saas-idp-mesh.json`、`ai-model-hub.json`、`k8s-platform-ops.json`，完整对照见 [可观测性与生产部署手册 §3](observability-and-deploy.md#3-configpresets-四套行业预设场景)）。

配置文件经 `boundedFile`（`Lstat` + `SameFile` 拒符号链接、`<= 32 KiB`）→ `safejson.Decode`（UTF-8、键名 `[a-z_]`、零 `null`、零重复键、禁未知字段、深度 `<= 12`）→ `scene.Compile` 三级校验：
- 核心必填字段：`version`、`product`、`org`、`domain`、`server_header`、`token_prefix`（`2..8` 位 `[a-z0-9]`）、`seed`（`uint32 != 0`）、`deep_loop_depth`（`2..64`）、`regions`（`1..16`）、`tiers`（`2..16`）、`services`（`2..32`）、`lure_accounts`（`1..16`）；
- 可选扩展字段：`cookie_name`（默认 `"app_sid"`）、`hosts`（`0..16`）、`enable_org_mesh`（默认 `false`）、`custom_lures`（`0..32` 项）。

---

## 4. 生产蜜网、DMZ 部署与官方 `deploy/` 编排套件

### 4.1 密钥、TLS 证书、Drift/Doctor 预检与 Nginx / Edge 接入基线

- **隔离网段**：部署于独立 DMZ/蜜网 VLAN，出站默认拒绝；`-console` 与 Edge `-admin` 强制仅回环绑定，远程访问经 SSH 隧道或共享回环侧车。
- **`0600` 密钥与 TLS 私钥生成**：`sudo -u ouroboros sh -c 'umask 077 && openssl rand -base64 32 | tr "+/" "-_" | tr -d "=" > /etc/ouroboros/console.key'`；`ouroboros`、`ouroboros-edge` 与 `ouroboros doctor` 均强检普通文件非符号链接与 `mode & 0077 == 0`（含 `-tls-key`）。
- **前置 Nginx 配合 `-trust-proxy`**：务必设置 `merge_slashes off;`、`client_max_body_size 32k;`、`proxy_set_header X-Forwarded-For $remote_addr;`、`proxy_read_timeout 30s;`（高于 `delayMax + 8s`），且仅当 `-listen` 仅对受信任反代可达时才开启 `-trust-proxy`。如需捕获真实攻击客户端 TLS JA4，请直接暴露 `ouroboros -tls-listen` 或采用 L4 TCP 透传。

### 4.2 官方生产编排套件（`deploy/`，全量升级 `v5.2.0`）

详细拓扑、**77 族 / 83 序列** OpenMetrics、Console UI v5.2 与 **30 条 Prometheus 告警**详见 [可观测性与生产部署手册 §2](observability-and-deploy.md#2-deploy-生产编排套件与共享回环拓扑)：

| 编排形态 | 仓库官方文件 | 核心安全与 v5.2.0 运维要点 |
| :--- | :--- | :--- |
| **Linux `systemd`** | `deploy/systemd/{ouroboros,ouroboros-edge}.service` | 共享 `ouroboros:ouroboros` 与 `UMask=0077`；`ouroboros.service` 默认启用 `-log-max-bytes 52428800 -log-max-backups 5` 并附全协议监听与联邦 `-fed-*` 示例，`ouroboros-edge.service` 配 `ExecReload=/bin/kill -HUP $MAINPID` 零停机热重载 |
| **Docker & Compose** | `deploy/Dockerfile`、`deploy/docker-compose.yml`、`deploy/prometheus/{prometheus,alerts}.yml` | Distroless `v5.2.0`（5 枚二进制 + 4 套预设，`USER 65532:65532`）；`ouroboros-edge` 与 `prometheus` 共享 `ouroboros` 回环；预留注释化的多协议监听与 Edge 突发分流示例；**30 条告警规则** |
| **Kubernetes Kustomize（7 份）** | `deploy/k8s/*.yaml` | Pod Security `restricted`、`subPath` 避开 `..data` 符号链接、`prepare-console-key` RAM `emptyDir` `0600` 密钥、镜像锁 `ouroboros:v5.2.0`、3 条默认全拒 `NetworkPolicy` |
| **多架构可复现发版** | `deploy/scripts/build-release.sh` | 默认 `VERSION=v5.2.0`，静态产出 5 枚二进制与确定性 `SHA256SUMS.txt` |

---

## 5. SIEM 日志、24/7 轮转、离线取证、Signed Webhook v2 与 Prometheus 监控

- **原生 JSONL 与 OCSF `2004`（`OCSFProductVersion = "v5.2.0"` + `unmapped.ja4`）**：`-log-format ocsf` 输出标准 Detection Finding（`class_uid: 2004`），配合 `-log-max-bytes` / `-log-max-backups` 实现 24/7 `0600` 有界自动轮转，可直接供 Amazon Security Lake、Splunk ES、Elastic Security、`ouroboros forensics`（**13 项 ATT&CK 含 `T1555.006`、`T1087.002` 与 `T1610`**）与 `ouroboros-bridge feedback` 消费。
- **Signed Webhook v2（轻量退避重试）**：`schema_version: "ouroboros.webhook.v2"`，携带 `X-Ouroboros-Signature-256: sha256=<hex>`（`HMAC-SHA256(secret, raw_body)`）、`X-Ouroboros-Confidence-Tier` 与 `correlated_ips`，非阻塞 256 槽队列 + 3s 单次超时 + 网络错/`5xx` 退避重试 `50ms`/`150ms` 最多 2 次（`stopCtx` 即刻取消不阻停机）。
- **Prometheus OpenMetrics 监控（77 族 / 83 序列 + 30 条告警）**：
  - **`ouroboros_vault_probes_total`**（`OuroborosVaultDecoyProbed`）、**`ouroboros_consul_probes_total`**（`OuroborosConsulDecoyProbed`）、**`ouroboros_etcd_probes_total`**（`OuroborosEtcdDecoyProbed`）、**`ouroboros_edge_auto_diverts_total`**（`OuroborosEdgeAutoDivertBurst`）与 **`ouroboros_edge_burst_tracked_ips`**；
  - `ouroboros_ldap_probes_total`、`ouroboros_memcached_probes_total`、`ouroboros_mysql_probes_total`、`ouroboros_container_api_probes_total`、`ouroboros_tls_fingerprints_total`、`ouroboros_websocket_sessions_total`、`ouroboros_sink_log_rotations_total`、`ouroboros_smtp_probes_total`、`ouroboros_ai_gateway_probes_total`、`ouroboros_federation_verdicts_active`、`ouroboros_redis/pg/dns_probes_total`、`ouroboros_edge_decoy_failovers_total`、`ouroboros_edge_tarpit_ms_total` 与下沉丢弃/错误指标。

---

## 6. 相关文档

- **Vault/Consul/etcd 云密钥控制面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift`**详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Redis RESP、PostgreSQL Wire、RFC 5321/4954 SMTP、RFC 4511 LDAPv3 目录诱饵与 Memcached ASCII 缓存诱饵详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10、Docker/OCI 容器逃逸诱捕与 `ouroboros doctor` 7 项审计（**60 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 原生 TLS JA4、RFC 6455 WebSocket、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 Sim CI/CD 回归闸门详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦、合成 AI 网关/RAG 与 **13 项** ATT&CK（含 `T1555.006`、`T1087.002`）离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- OpenMetrics **60 + 17 = 77 指标族（83 序列）**、Console UI v5.2（16 格条）、**30 条 Prometheus 告警**、`deploy/` 编排与 4 套预设详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **18 包 57 项微基准**与 `ouroboros-sim v5.2.0` 实测详见 [量化性能基准报告](benchmarks.md)。
- 离线五格式场景编译器与 `diff` 详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- Per-IP 突发自动分流、原生 TLS、多诱饵高可用池与 L3/L4 自适应 Tarpit 详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- 多协议 MTD 与 STIX 2.1 详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md)。
- `-nodes` 联邦拓扑、8 项 `preflight`、`drift` 审计与 `ouroboros-sim v5.2.0` 详见 [Bridge 与 Sim 指南](bridge.md)。
- **28/28 有测 Go 包**架构详见 [系统架构与包契约](architecture.md)。
- 安全边界与 **26 个原生 Go `func Fuzz*`** 详见 [安全边界与合规](../SECURITY.md) 与 [主动防御评估体系](evaluation.md)。
