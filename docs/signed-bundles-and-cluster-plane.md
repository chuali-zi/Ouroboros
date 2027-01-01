# Ouroboros v6.0.0 签名策略分发包、集群指挥面与边缘防回滚热更新手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v6.0.0** 三大核心架构演进支柱的权威工程参考手册。文中所有结构体字段、JSON Schema、HTTP 请求/响应头、CLI 参数、退出码、哨兵错误、锁序不变量、指标与告警规则及真机实测数据均逐字核验自仓库 Go 1.22 纯标准库源码（全仓 **30/30 有测试覆盖 Go 包**、**5 枚零依赖 CLI (`v6.0.0`)**、**30 HoneyToken 通道**、**60 Core (66 序列) + 20 Edge (20 序列) = 80 OpenMetrics 族 / 86 序列**、**32 条 Prometheus 告警**、**13 项 MITRE ATT&CK**、**30 个原生 Go `func Fuzz*`（跨 20 包）**、**21 包 / 61 项微基准**，零第三方 `require`，零 CGO，零 `os/exec`）：

1. **支柱一：纯 Go 零依赖签名策略/场景分发包（`internal/bundle` + `ouroboros-bridge sign-bundle` / `verify-bundle`）**：新增第 **30** 个 Go 包 `internal/bundle`（Layer-0 纯 stdlib 叶包，零 `internal/*`、零 `regexp`、零 `os/exec`），定义严格 13 字段签名信封 **`ouroboros-bundle-v1`**、内容寻址 `bundle_id` 与非敏感 `key_id`、域分离规范化 HMAC-SHA256 签名串、先认证再解码 7 步 Fail-Closed 验签流水线、6 个哨兵错误、`0600` 密钥权限与 `os.Lstat`/`os.SameFile` 防 TOCTOU 原子 I/O，以及 `ouroboros-bridge sign-bundle` / `verify-bundle` 退出码 `0`/`1`/`2` 签发与验收工作流（Bench #60 `BenchmarkBundleSignVerify` **`31.96 µs/op`**、Fuzz #29 `FuzzBundleVerify`）；
2. **支柱二：联邦签名包发布与集群指挥面（`internal/federation` + `internal/console` + `cmd/ouroboros` + `internal/doctor`）**：`*federation.Hub` 新增强制前置 HMAC 鉴权的 **`GET /federation/bundle`**（`X-Ouroboros-Fed-Timestamp` + `X-Ouroboros-Fed-Sig`，鉴权失败零 ETag/存在性泄露）、无锁 `atomic.Pointer` 托管与 `SIGHUP` 防回滚幂等热重载、无锁原子 per-peer 健康追踪与 `ClusterSummary()`；`internal/console` 零耦合新增 **`GET /control/cluster`**（`ouroboros-cluster-v1`，先 `authorize` 再取状态与弱 ETag `304`）与 **Console UI `OUROBOROS v6.0`** 纯 DOM 安全「联邦集群与策略面」标签页（`BEGIN/END CLUSTER PLANE MODULE`，静态审计零 `innerHTML`/零 `.style.`/零内联事件）；`ouroboros doctor` 新增可选第 8 项 **`signed_bundle_audit`**（`<24h` 过期轮换预警，未指定时严格保持原 7 项 100% 向后兼容）；
3. **支柱三：`ouroboros-edge v6.0.0` 远程签名策略拉取与防回滚原子热更新（`internal/edge/puller.go` + `proxy.go` + `metrics.go` + `alerts.yml`）**：在 100% 兼容本地 `-plan` 的基础上新增 `-policy-url` / `-policy-key-file` / `-policy-poll` 三种启动组合（纯 `-plan` / 纯 `-policy-url` Fail-Open 起步 / 混合兜底热覆盖），以 6 行纯 stdlib HMAC-SHA256 零耦合对接 `federation.Hub` 或静态 HTTP 源，支持 `If-None-Match` `304` 与无 ETag 静态源 SHA-256 静默去重、严格 `StrictGreater` 防回滚与篡改拒收保旧策略不变量，并扩展 Edge 指标至 **20 族 / 20 序列**（全栈 **80 族 / 86 序列**）与 **32 条 Prometheus 告警**（Bench #61 `BenchmarkEdgeBundleVerifyAndApply` **`40.95 µs/op`**、Fuzz #30 `FuzzEdgeBundleApply`）。

---

## 1. v6.0.0 签名策略分发闭环与集群指挥面架构总览

v6.0.0 彻底打通了“**预渗透编译 → 离线 HMAC-SHA256 签发与验签 → Doctor 审计 → 联邦节点鉴权托管与 SIGHUP 升级 → 边缘网关集群定时拉取、防回滚原子热切换 → Console UI v6.0 集群指挥面与 Prometheus 80 族 / 32 告警观测**”的全链路生产闭环：

```mermaid
flowchart LR
    subgraph SignLayer["支柱一：离线签发与验签层 (internal/bundle + ouroboros-bridge v6.0.0)"]
        COMP["ouroboros-bridge compile (defense-plan.json + scenario.json)"]
        SIGN["ouroboros-bridge sign-bundle (-revision {rev} -key-file 0600 -ttl)"]
        VRFY["ouroboros-bridge verify-bundle (退出码 0/1/2 + 7步先认证后解码)"]
        DOC["ouroboros doctor (默认7项 + 可选第8项 signed_bundle_audit)"]
        COMP --> SIGN --> VRFY
        SIGN --> DOC
    end

    subgraph ControlPlane["支柱二：联邦托管与集群指挥面 (ouroboros v6.0.0)"]
        HUB["federation.Hub (无锁 atomic.Pointer + SIGHUP rev>=curRev 热重载)"]
        BEND["GET /federation/bundle (强制前置 HMAC 鉴权 -> 强 ETag 304 / 200)"]
        PEERS["无锁 per-peer 健康追踪 (peerState 原子计数 -> ClusterSummary)"]
        CLAPI["GET /control/cluster (ouroboros-cluster-v1, authorize前置 + 弱ETag 304)"]
        UI["Console UI v6.0 (纯 DOM 集群与策略面板, 零 innerHTML/style)"]
        HUB --> BEND
        HUB --> PEERS
        PEERS --> CLAPI --> UI
        HUB --> CLAPI
    end

    subgraph EdgePlane["支柱三：边缘远程拉取与防回滚热更新 (ouroboros-edge v6.0.0)"]
        PULL["edge.BundlePuller (-policy-url -policy-key-file -policy-poll)"]
        DEDUP["304 Not Modified / 无ETag SHA-256 静默去重"]
        APPLY["Proxy.ApplyBundleBytes (reloadMu 内 StrictGreater 防回滚 + Fail-Safe)"]
        SERVE["Proxy.ServeHTTP (完全无锁 p.policy.Load)"]
        EMET["GET /edge/metrics (20 族 / 20 序列) + 32 条 Prometheus 告警"]
        PULL --> DEDUP --> APPLY --> SERVE
        APPLY --> EMET
    end

    SIGN -->|"signed-bundle.json (ouroboros-bundle-v1)"| HUB
    BEND -->|"GET + X-Ouroboros-Fed-Timestamp + X-Ouroboros-Fed-Sig + If-None-Match"| PULL
```

### 1.1 端到端签发、发布、SIGHUP 升级与抗篡改/抗回滚时序

```mermaid
sequenceDiagram
    participant Ops as "CI / 运维签发 (ouroboros-bridge)"
    participant Core as "ouroboros serve (federation.Hub + Console)"
    participant Edge as "ouroboros-edge (BundlePuller + Proxy)"
    participant Prom as "Prometheus (80 族 / 32 告警)"

    Ops->>Ops: "sign-bundle -revision 1 -ttl 72h -> signed-bundle.json"
    Ops->>Ops: "verify-bundle -min-revision 1 (退出码 0)"
    Ops->>Core: "启动 -bundle-file signed-bundle.json (验证并原子发布 rev=1)"
    Edge->>Core: "GET /federation/bundle (X-Ouroboros-Fed-Timestamp + Sig)"
    Core-->>Edge: "200 OK + ETag + X-Ouroboros-Bundle-Revision: 1"
    Edge->>Edge: "ApplyBundleBytes (7步验签 + rev 1 > 0 -> 原子激活, rev=1)"
    Edge->>Core: "下轮轮询携带 If-None-Match: ETag"
    Core-->>Edge: "304 Not Modified (零带宽载荷, 静默返回)"
    Ops->>Core: "原子替换 signed-bundle.json (rev=2) 并发送 SIGHUP"
    Core->>Core: "bundle.Verify(rev>=1) 通过 -> CAS 更新 Hub 与 ClusterBundle"
    Edge->>Core: "GET /federation/bundle (If-None-Match: 旧 ETag)"
    Core-->>Edge: "200 OK + 新 ETag + X-Ouroboros-Bundle-Revision: 2"
    Edge->>Edge: "ApplyBundleBytes (rev 2 > 1 -> 原子热更新, rev=2)"
    Edge->>Edge: "若收到篡改包或 rev<=2 回滚包 → 拒收并保留 rev=2 现役策略"
    Edge-->>Prom: "bundle_rejections_total++ -> 触发 OuroborosEdgeBundleRejected (critical)"
    Core-->>Prom: "Console UI v6.0 经 GET /control/cluster 展示 rev=2 与 Peer 健康度"
```

---

## 2. 支柱一：纯 Go 零依赖签名策略/场景分发包（`internal/bundle`）

`internal/bundle` 是 Ouroboros v6.0.0 新增的第 **30** 个 Go 包，位于 Import DAG 的 **Layer-0 纯标准库叶节点**：仅依赖 Go 1.22 标准库（`bytes`, `crypto/hmac`, `crypto/sha256`, `crypto/subtle`, `encoding/base64`, `encoding/hex`, `encoding/json`, `errors`, `fmt`, `io`, `os`, `path/filepath`, `runtime`, `strconv`, `strings`, `time`, `unicode/utf8`），**严格零 `internal/*` 导入、零 `regexp`、零 `os/exec`、零第三方依赖**。

### 2.1 冻结常量与 6 个哨兵错误

源码位于 [`internal/bundle/bundle.go`](../internal/bundle/bundle.go)：

| 常量 / 哨兵错误 | 精确值 / 语义 | 安全作用 |
| :--- | :--- | :--- |
| `SchemaVersion` | `"ouroboros-bundle-v1"` | 冻结签名分发包协议版本，拒绝未知 Schema |
| `SignatureAlg` | `"HMAC-SHA256"` | 唯一允许的对称认证算法，防算法降级攻击 |
| `MaxBundleBytes` | `8 << 20`（`8 MiB`） | 限制签发、磁盘读取、网络拉取与 JSON 解码的绝对字节上界 |
| `MinKeyBytes` / `MaxKeyBytes` | `32` / `128`（字节） | 强制 256–1024 bit 高熵 HMAC 密钥，磁盘密钥文件上限 `maxKeyFileBytes = 144 B` |
| `DefaultClockSkew` / `MaxClockSkew` | `30s` / `5m` | 签发/过期时间窗默认与最大时钟容忍度（`<=0` 取 `30s`，`>5m` 钳位为 `5m`） |
| `defaultIssuer` / `maxIssuerLen` | `"ouroboros-bridge"` / `128` | 签发者标识默认名与长度上界（仅限可见 ASCII `0x20..0x7e`，禁全空白与控制字符） |
| **`ErrInvalidBundle`** | `"bundle: invalid bundle"` | 空包、超 8 MiB、非 UTF-8、非法/未知/重复/尾数据 JSON、元数据格式错误、`bundle_id` 不一致或符号链接目标 |
| **`ErrSignatureInvalid`** | `"bundle: signature invalid"` | 恒定时间 HMAC-SHA256 验签或 `key_id` 校验失败 |
| **`ErrDigestMismatch`** | `"bundle: payload digest mismatch"` | 严格无空白 Base64 解码失败、解码为空或 `policy_sha256`/`scenario_sha256` 恒定时间校验不匹配 |
| **`ErrExpired`** | `"bundle: expired or not yet valid"` | 超过 `expires_at + skew` 已过期，或 `issued_at > now + skew` 未来签发 |
| **`ErrRollback`** | `"bundle: revision rollback rejected"` | 违反单调递增版本号策略（`StrictGreater` 下 `rev <= MinRevision`，或非严格模式下 `MinRevision > 0 && rev < MinRevision`） |
| **`ErrKeyInvalid`** | `"bundle: invalid key"` | 密钥长度不在 `32..128 B`、密钥文件为符号链接/非普通文件/超限/权限违反 `0600` 或 TOCTOU 竞争变化 |

### 2.2 `ouroboros-bundle-v1` 严格 13 字段信封结构

`Bundle` 结构体定义严格 **13 个 JSON 字段**；`decodeBundleStrict` 使用 `json.NewDecoder` 配合 `DisallowUnknownFields()`、`UseNumber()`、13 位去重掩码 `seen uint16`、纯数字 `parseStrictUint64`（拒负号/浮点/科学计数法）与尾字节 `io.EOF` 断言，彻底杜绝 JSON 走私、重复键覆盖与尾部垃圾注入：

| # | JSON 字段名 | Go 类型 | 必填 | 格式与安全约束 |
| :-: | :--- | :--- | :---: | :--- |
| 1 | `schema_version` | `string` | 是 | 必须精确等于 `"ouroboros-bundle-v1"` |
| 2 | `bundle_id` | `string` | 是 | 内容寻址标识：`"bndl-"` + 24 位小写十六进制 |
| 3 | `revision` | `uint64` | 是 | 严格无符号整数，`>= 1`（用于防回滚单调比较） |
| 4 | `issued_at` | `string` | 是 | RFC3339 UTC 时间戳，强制以 `"Z"` 结尾（秒级截断，非零） |
| 5 | `expires_at` | `string` | 否（`omitempty`） | 可选 RFC3339 UTC 时间戳，若存在则必须严格大于 `issued_at` |
| 6 | `issuer` | `string` | 是 | `1..128` 字节可见 ASCII，非全空白，默认 `"ouroboros-bridge"` |
| 7 | `policy_sha256` | `string` | 是 | 原始 `defense-plan.json` 字节的 64 位小写十六进制 SHA-256 |
| 8 | `policy_b64` | `string` | 是 | 原始策略字节的严格标准 Base64（`[A-Za-z0-9+/=]`，长度须为 4 的倍数，严禁任意空白/换行） |
| 9 | `scenario_sha256` | `string` | 否（`omitempty`） | 可选 `scenario.json` 的 64 位小写十六进制 SHA-256（与 `scenario_b64` 必须同时存在或同时为空） |
| 10 | `scenario_b64` | `string` | 否（`omitempty`） | 可选 `scenario.json` 的严格标准 Base64（与 `scenario_sha256` 严格成对） |
| 11 | `signature_alg` | `string` | 是 | 必须精确等于 `"HMAC-SHA256"` |
| 12 | `key_id` | `string` | 是 | 非敏感密钥标识：`"kid-"` + 16 位小写十六进制（绝不泄露密钥明文） |
| 13 | `signature_hex` | `string` | 是 | 64 位小写十六进制 HMAC-SHA256 签名 |

### 2.3 内容寻址 `bundle_id`、非敏感 `key_id` 与域分离签名串

所有密码学摘要均显式携带版本化域分离前缀，防止不同用途消息发生跨协议哈希碰撞：

1. **非敏感 `key_id`（`bundle.KeyID(key)`）**：
   ```text
   key_id = "kid-" + hex(SHA256("ouroboros-bundle-key-id-v1\x00" || key))[:16]
   ```
   仅输出 64 bit 域分离哈希前缀（20 字符），可在 CLI、日志、Doctor 审计报告与 `/control/cluster` 中安全展示以辅助密钥轮换排障，绝不回显原始 HMAC 密钥字节。
2. **内容寻址 `bundle_id`（`computeBundleID`）**：
   对 9 个规范元数据字段以 `\x00`（NUL）分隔拼接后取 SHA-256 前 12 字节（24 位十六进制）：
   ```text
   bundle_id = "bndl-" + hex(SHA256(
       "ouroboros-bundle-id-v1\x00" ||
       schema_version || "\x00" || decimal(revision) || "\x00" ||
       issued_at || "\x00" || expires_at || "\x00" ||
       issuer || "\x00" || policy_sha256 || "\x00" ||
       scenario_sha256 || "\x00" || signature_alg || "\x00" ||
       key_id || "\x00"
   ))[:24]
   ```
3. **域分离规范化 HMAC-SHA256 签名输入（`appendCanonicalSigningInput`）**：
   所有元数据字段均严格禁止 `\r`、`\n`、`\x00`，确保键值行格式不可被换行注入伪造：
   ```text
   ouroboros-bundle-sig-v1
   schema_version=<schema_version>
   bundle_id=<bundle_id>
   revision=<decimal_revision>
   issued_at=<issued_at>
   expires_at=<expires_at>
   issuer=<issuer>
   policy_sha256=<policy_sha256>
   scenario_sha256=<scenario_sha256>
   signature_alg=<signature_alg>
   key_id=<key_id>
   ```
   （末尾带单个 `\n` 换行符；使用栈上 `[768]byte` 缓冲零逃逸拼装后计算 `HMAC-SHA256(key, input)`。）

### 2.4 先认证再解码 7 步 Fail-Closed 验签流水线

`bundle.Verify(raw []byte, opts VerifyOptions) (*Verified, error)` 强制执行**先认证再解码大载荷（Authenticate-Before-Decode）**原则——恶意伪造的超大 `policy_b64` / `scenario_b64` 在触发 Base64 解码与内存分配之前，即已在第 3 步被恒定时间 HMAC 鉴权直接拦截：

| 步骤 | 执行内容 | 失败返回哨兵错误 |
| :-: | :--- | :--- |
| **Step 1** | 校验 `1 <= len(raw) <= MaxBundleBytes (8 MiB)`、合法 UTF-8 与 `decodeBundleStrict`（禁未知字段、禁重复字段、禁非无符号整数 `revision`、禁 EOF 后尾数据） | `ErrInvalidBundle` |
| **Step 2** | 校验验证密钥长度 `32..128 B`（`validateKey`）与 13 字段元数据格式（禁 `\r`/`\n`/`\x00`、精确 Schema/算法、RFC3339 UTC `Z`、`expires_at > issued_at`、可见 ASCII `issuer`、配对 `scenario_*`、小写十六进制长度） | `ErrKeyInvalid` / `ErrInvalidBundle` |
| **Step 3** | **恒定时间认证（解载荷前）**：同时计算 `hmac.Equal(gotSig, expectedSig)` 与 `subtle.ConstantTimeCompare(b.KeyID, KeyID(opts.Key)) == 1`，任一不符立即拒绝 | `ErrSignatureInvalid` |
| **Step 4** | **内容寻址一致性核验**：重新计算 `computeBundleID(&b)` 并以 `subtle.ConstantTimeCompare` 比对 `b.BundleID` | `ErrInvalidBundle` |
| **Step 5** | **严格 Base64 解码与摘要核验**：逐字节白名单 `validBase64Byte`（拒任意空白/换行）+ `base64.StdEncoding.Strict()` 解码 `policy_b64`（及可选 `scenario_b64`），拒绝空载荷并以 `verifyDigestConstTime` 恒定时间比对 `policy_sha256` / `scenario_sha256` | `ErrDigestMismatch` |
| **Step 6** | **时间窗与过期校验**：`skew` 钳位至 `[30s, 5m]`；拒绝 `issued_at > now + skew`（未来签发）以及 `hasExpiry && now > expires_at + skew`（已过期） | `ErrExpired` |
| **Step 7** | **单调防回滚强制检查**：若 `StrictGreater == true` 则要求 `revision > MinRevision`（边缘拉取模式）；否则当 `MinRevision > 0` 时要求 `revision >= MinRevision`（支持 `ouroboros serve` 幂等 `SIGHUP` 热重载与 `verify-bundle -min-revision`） | `ErrRollback` |

验证通过后返回 `*Verified`（含 `Bundle`, `PolicyBytes`, `ScenarioBytes`, `IssuedAt`, `ExpiresAt`, `HasExpiry`, `RawSHA256`）。

### 2.5 `0600` 密钥权限、防 TOCTOU 文件 I/O 与导出 API

`internal/bundle` 导出 3 个安全文件原语，全面抵御符号链接劫持、目录覆写与竞态换包（TOCTOU）：

- **`LoadKeyFile(path string) ([]byte, error)`**：先 `os.Lstat` 拒绝符号链接/非普通文件/超 `144 B`，在非 Windows 平台强制 `info.Mode().Perm()&0177 == 0`（仅允许 `0600`/`0400` 等纯属主权限，拒绝组/其他用户任意读写执行位与属主执行位）；`os.Open` 后再次 `f.Stat()` 并以 **`os.SameFile(info, opened)`** 复核 inode、普通文件属性、权限与大小；`io.LimitReader(f, 145)` 有界读取，剥离最多一个首尾 LF/CRLF 换行并校验 `32..128 B`，返回独立防御性拷贝。
- **`ReadFile(path string) ([]byte, error)`**：同样的 `os.Lstat` + 拒符号链接/非普通文件 + `os.SameFile` 防 TOCTOU + `MaxBundleBytes`（`8 MiB`）有界读取。
- **`WriteFileAtomic(path string, raw []byte, perm os.FileMode) error`**：落盘前后两次 `checkWritableTarget`（拒绝覆写已存在的符号链接、目录或非普通文件），在同目录执行 `os.CreateTemp` → `Write` → `Sync` → `Chmod`（默认 `0644`）→ `Close` → `os.Rename`，任意环节失败自动清理临时文件。

完整导出接口清单：
- 函数：`KeyID(key []byte) string`、`Sign(policyBytes, key []byte, opts SignOptions) (*Bundle, []byte, error)`、`Verify(raw []byte, opts VerifyOptions) (*Verified, error)`、`LoadKeyFile(path string) ([]byte, error)`、`ReadFile(path string) ([]byte, error)`、`WriteFileAtomic(path string, raw []byte, perm os.FileMode) error`；
- 结构体：`Bundle`、`SignOptions`（`Revision`, `Issuer`, `ScenarioBytes`, `IssuedAt`, `TTL`）、`VerifyOptions`（`Key`, `Now`, `ClockSkew`, `MinRevision`, `StrictGreater`）、`Verified`。

### 2.6 `ouroboros-bridge sign-bundle` 与 `verify-bundle` CLI 工作流

`cmd/ouroboros-bridge`（`v6.0.0`）新增 `sign-bundle` 与 `verify-bundle` 子命令（源码：[`cmd/ouroboros-bridge/main.go`](../cmd/ouroboros-bridge/main.go)），密钥在函数退出前严格执行 `defer clear(key)` 内存擦除且永不输出明文：

#### 1) `ouroboros-bridge sign-bundle`

| 参数 | 类型 / 默认值 | 必填 | 说明与签名前强校验 |
| :--- | :--- | :---: | :--- |
| `-plan` | `string` | 是 | `defense-plan.json` 文件或 `ouroboros-bridge compile` 输出目录（自动定位 `<dir>/defense-plan.json`）；经 `Lstat`/`SameFile` 拒符号链接，签名前以 `edge.LoadPolicyBytes` 强检合法性（`<= 8 MiB`） |
| `-key-file` | `string` | 是 | `0600` 非符号链接 HMAC 密钥文件（`32..128 B`），经 `bundle.LoadKeyFile` 读取 |
| `-out` | `string` | 是 | 输出路径（`bundle.WriteFileAtomic(..., 0644)` 原子落盘）或 `-`（向 stdout 输出纯 JSON） |
| `-revision` | `uint64` | 是 | 单调递增修订号（必须 `>= 1`） |
| `-scenario` | `string` (`""`) | 否 | 可选内嵌 `scenario.json`（`<= 32 KiB`），签名前以 `scene.Compile` 强检 |
| `-issuer` | `string` (`"ouroboros-bridge"`) | 否 | 签发者标识（`1..128 B` 可见 ASCII） |
| `-ttl` | `duration` (`0`) | 否 | 可选有效期（`>= 0`；`0` 表示永不过期，生产建议如 `72h` / `168h` 并结合 `doctor` `<24h` 预警轮换） |

退出码：`0` = 签发成功，`2` = 参数错误、文件/符号链接/权限错误、策略或场景校验失败。

#### 2) `ouroboros-bridge verify-bundle`

| 参数 | 类型 / 默认值 | 必填 | 说明 |
| :--- | :--- | :---: | :--- |
| `-in` | `string` | 是 | 待验签的签名策略包 JSON 文件路径（经 `bundle.ReadFile` 拒符号链接） |
| `-key-file` | `string` | 是 | `0600` 非符号链接 HMAC 密钥文件（经 `bundle.LoadKeyFile` 校验） |
| `-min-revision` | `uint64` (`0`) | 否 | 最低允许修订号（`0` 不设下界；`> 0` 时要求 `revision >= min-revision`） |
| `-json` | `bool` (`false`) | 否 | 输出结构化验证 JSON（`valid`, `schema_version`, `bundle_id`, `revision`, `issuer`, `key_id`, `signature_alg`, `issued_at`, `expires_at`, `has_expiry`, `policy_sha256`, `scenario_sha256`, `has_scenario`, `raw_sha256`, `virtual_patches`, `shadow_diverts`, `policy_token_prefix`, `scenario_world_id`, `scenario_domain`, `error_code`, `error`） |

**严格退出码语义**：
- **`0`**：全部校验通过（7 步 `bundle.Verify` + `edge.LoadPolicyBytes` + 可选 `scene.Compile` 全部合法）；
- **`1`**：包内容验证失败——含签名不匹配（`signature_invalid`）、载荷摘要篡改（`digest_mismatch`）、过期或未来签发（`expired`）、版本回滚（`rollback`）、包结构非法（`invalid_bundle`）、内嵌策略非法（`invalid_policy`）或内嵌场景非法（`invalid_scenario`）；
- **`2`**：CLI 参数错误、密钥长度/权限/符号链接错误（`key_invalid`）或输入文件读取/I/O 错误。

**性能与模糊测试门禁**：
- **Bench #60（`BenchmarkBundleSignVerify-4`）**：真机实测完整 `Sign`（含 32 条 IP 策略 + 场景 + 24h TTL）+ `Verify`（`StrictGreater: true`）往返仅 **`31,955 ns/op`（`31.96 µs`）、`15,989 B/op`、`251 allocs/op`**；
- **Fuzz #29（`FuzzBundleVerify`）**：验证任意畸形 JSON、重复键、尾数据、空白 Base64、篡改载荷与过期时间下零 panic、零密钥泄露、仅返回 6 个哨兵错误之一且任何通过项满足全部不变量。

---

## 3. 支柱二：联邦签名包发布与集群指挥面

v6.0.0 将既有的跨节点威胁裁决联邦（`internal/federation`）扩展为**同时承载“威胁裁决同步 + 签名策略包分发 + 无锁集群健康视图”的统一控制面**，并通过 `internal/console` 与 `internal/doctor` 为蓝队运维提供只读可视化与上线前自动化审计。

### 3.1 `*federation.Hub` 托管与强制前置 HMAC 鉴权（`GET /federation/bundle`）

`internal/federation` 保持 Layer-0 纯 stdlib 叶包地位（**零 `internal/*` 导入**），在既有 `POST /federation/ingest` 旁新增 **`GET /federation/bundle`**（源码：[`internal/federation/federation.go`](../internal/federation/federation.go)）：

| 常量 / 方法 | 精确定义 | 工程行为与安全不变量 |
| :--- | :--- | :--- |
| `BundlePath` | `"/federation/bundle"` | 联邦监听端口的签名包分发路径（与 `IngestPath = "/federation/ingest"` 同属 `Hub.Handler()`） |
| `TimestampHeader` | `"X-Ouroboros-Fed-Timestamp"` | GET 请求规范 Unix 秒级时间戳（必须单值、非负纯十进制无前导零，且落在 `±h.clockSkew` 默认 `±5m` 内） |
| `SignatureHeader` | `"X-Ouroboros-Fed-Sig"` | 签名头 `"sha256=<64位小写hex>"`，签名输入固定为 **`"GET\n/federation/bundle\n" + ts`** |
| `BundleRevisionHeader` | `"X-Ouroboros-Bundle-Revision"` | 响应头，返回当前托管包的十进制单调修订号（`200` 与 `304` 均下发） |
| `BundleIDHeader` | `"X-Ouroboros-Bundle-ID"` | 响应头，返回当前托管包内容寻址 `bundle_id`（`200` 与 `304` 均下发） |
| `MaxBundleBytes` | `8 << 20`（`8 MiB`） | 托管包体最大字节数，与 `bundle.MaxBundleBytes` 严格对齐 |
| `SignBundleRequest(key, at)` | `(timestamp, signature string)` | 为客户端生成规范时间戳与 `sha256=<hex>` 请求签名 |
| `(*Hub).SetBundleAuthKey(key)` | `error` | 可选配置独立于联邦 `SharedKey` 的分发鉴权密钥（`32..128 B` 防御性拷贝；传入空切片则回退至 `h.sharedKey`） |
| `(*Hub).SetBundleBytes(raw, rev, id)` | `error` | 无锁 CAS 更新 `atomic.Pointer[publishedBundle]`：防御性拷贝、`<= 8 MiB`、`rev >= 1`、拒绝回滚 **`rev < cur.rev`**、允许 **`rev >= cur.rev`** 支持幂等 `SIGHUP`，计算强 ETag **`"` + `sha256(raw)[:16]` + `"`** |
| `(*Hub).BundleStatus()` | `BundleStatus` | 完全无锁返回当前托管元数据（`published`, `revision`, `bundle_id`, `etag`, `sha256`, `size_bytes`, `published_at`） |

**防 `defense-plan.json` 信息泄露的严格请求处理序（`serveBundle`）**：

1. 非 `GET` 请求 → **`405 Method Not Allowed`** + `Allow: GET` + `{"error":"method_not_allowed"}`；
2. 含任意查询串（`RawQuery != ""` 或 `ForceQuery`）→ **`400 Bad Request`** + `{"error":"query_not_allowed"}`；
3. 含请求体（`ContentLength > 0` / `TransferEncoding` / 非空 `r.Body` 探针）→ **`400 Bad Request`** + `{"error":"body_not_allowed"}`；
4. **强制前置 HMAC 鉴权（在检查是否发布包及设置 ETag 之前执行！）**：要求单值 `X-Ouroboros-Fed-Timestamp` 与单值 `X-Ouroboros-Fed-Sig`，恒定时间验证 `HMAC-SHA256(activeBundleAuthKey(), "GET\n/federation/bundle\n" + ts)` 且时间差在 `±h.clockSkew` 内；**失败直接递增 `authFailures` 并返回 `401 Unauthorized`（`{"error":"unauthorized"}`），绝不泄露 ETag、revision、bundle\_id 或包是否已发布**；
5. 鉴权通过后若尚未发布包 → **`404 Not Found`** + `{"error":"bundle_not_published"}`；
6. 已发布则下发 `ETag`、`X-Ouroboros-Bundle-Revision`、`X-Ouroboros-Bundle-ID`、`Cache-Control: no-store`：若请求头 `If-None-Match` 命中强/弱 ETag 或 `*` 则立即返回 **`304 Not Modified`**（清空 `Content-Type`），否则返回 **`200 OK`** 与原始签名包字节。

### 3.2 无锁 Per-Peer 健康追踪与 `ClusterSummary()`

`NewHub` 按配置的 `len(peers)` 预分配不可变长度的 `peerStates []peerState` 切片，每个 peer 独立持有 5 个纯原子字段（`lastSuccessUnixNano`, `lastFailureUnixNano`, `consecutiveFailures`, `successTotal`, `failureTotal`），在 `sendToPeer` 成败路径上零锁更新：

- **健康判定公式**：`Healthy = (successTotal > 0 && consecutiveFailures == 0)`（从未通信过的 peer 为待探测 `Healthy = false`，一旦推送成功即置 `consecutiveFailures = 0` 进入健康态，连续失败 `>= 1` 即转异常）；
- **`(*Hub).ClusterSummary() ClusterSummary`**：汇总本机 `NodeID`、`PeersConfigured`、`PeersHealthy`、`ActiveVerdicts`、全部 9 项同步与安全计数（`EnvelopesSent`, `EnvelopesRecv`, `VerdictsSent`, `VerdictsIngested`, `AuthFailures`, `ReplayRejected`, `LoopIgnored`, `PushErrors`, `Dropped`）、无锁 `BundleStatus` 及恒非 `nil` 的 `Peers []PeerStatus` 切片。

### 3.3 `ouroboros serve` 的 `-bundle-file` / `-bundle-key-file` 集成与 `SIGHUP` 热重载

`cmd/ouroboros serve`（`v6.0.0`）新增两项可选参数并支持单机或联邦双模式运行（源码：[`cmd/ouroboros/main.go`](../cmd/ouroboros/main.go)）：

- **`-bundle-file <path>`**：待托管和展示的签名策略包 JSON 文件路径；
- **`-bundle-key-file <path>`**：可选 `0600` HMAC 验证与分发密钥文件路径；未设时自动复用 `-fed-key-file`；
- **严格参数配对校验（非法退出码 `2`）**：
  - 指定 `-bundle-key-file` 但未指定 `-bundle-file` → 报错退出 `2`；
  - 指定 `-bundle-file` 但既未指定 `-bundle-key-file` 也未指定 `-fed-key-file` → 报错退出 `2`；
- **启动与热重载流程**：
  1. 读取密钥并在 `defer clear(bundleKey)` 退出擦除；若同时启用 `fedHub` 且 `bundleKey != fedKey`，自动调用 `fedHub.SetBundleAuthKey(bundleKey)` 实现联邦裁决与策略分发双密钥隔离；
  2. `bundlePublisher.LoadAndPublish()` 在启动时即通过 `bundle.ReadFile` + `bundle.Verify` 完成全 7 步验签并发布至 `fedHub.SetBundleBytes` 与内存原子元数据快照 `atomic.Pointer[console.ClusterBundle]`；
  3. **先注册 `signal.Notify(hupCh, syscall.SIGHUP)` 再打印启动横幅**，随后启动可取消的 `startBundleSIGHUPReloader` goroutine（退出时 `signal.Stop` + `cancel()` + `<-done` 零泄漏）。收到 `SIGHUP` 后以 `MinRevision: currentRev, StrictGreater: false` 重读并验签：
     - 修订号 `>= currentRev` 且签名合法：原子切换 `fedHub` 与 `ClusterBundle` 元数据并输出 `Bundle Reload: status=ok ...`；
     - 篡改、过期、回滚（`< currentRev`）或 I/O 错误：**Fail-Safe 保留当前在线旧包与元数据毫发无损**，经 `safeWrapBundleErr` 脱敏密钥后输出 `Bundle Reload: status=error ...`；
  4. 无论是否启用 `-fed-listen` / `-bundle-file`，只要开启 `-console` 均自动通过 `front.SetClusterProvider(...)` 注入线程安全的 `buildClusterState` 回调。

### 3.4 `GET /control/cluster`（`ouroboros-cluster-v1`）与 Console UI `OUROBOROS v6.0`

`internal/console` 严格遵守 DAG 边界——**零 `internal/federation`、零 `internal/bundle` 导入**，也不改动 `console.New` 既有签名或 `metrics.go`（Core OpenMetrics 稳定冻结 **60 族 / 66 序列**）。通过新增 [`internal/console/cluster.go`](../internal/console/cluster.go) 的值 DTO 与 `(*Console).SetClusterProvider(fn ClusterProvider)`（`atomic.Pointer[ClusterProvider]`）实现完全解耦：

- **API 契约（`GET /control/cluster`）**：
  - 仅允许 `GET`（非 GET → `405` + `Allow: GET`）、禁止任意查询参数与请求体（`400`）；
  - **先执行 `c.authorize(w, r)`（同源 `Origin`/`Sec-Fetch-Site` + 恒定时间 Bearer）再调用 `ClusterProvider` 或生成 ETag**：未认证返回 `401` / 跨源返回 `403`，零状态或 ETag 泄露；
  - 对 `(build, node_id, federation, bundle)` 剔除 `generated_at` 后计算 SHA-256 前 8 字节生成弱 ETag **`W/"cluster-v1-<16hex>"`**，匹配 `If-None-Match` 即返回 **`304 Not Modified`**；
  - 未配置 provider 时仍返回有效单机默认值（`schema_version: "ouroboros-cluster-v1"`, `federation.enabled: false`, `federation.peers: []`, `bundle.published: false`）。
- **JSON Schema 核心字段（零密钥、零原始包体泄露）**：
  - 顶层 `ClusterState`：`schema_version` (`"ouroboros-cluster-v1"`), `generated_at`, `build`, `node_id`, `federation`, `bundle`；
  - `ClusterFederation`：`enabled`, `node_id`, `listen_addr`, `peers_configured`, `peers_healthy`, `active_verdicts`, `envelopes_sent`, `envelopes_recv`, `verdicts_sent`, `verdicts_ingested`, `auth_failures`, `replay_rejected`, `loop_ignored`, `push_errors`, `dropped`, `peers`（非 nil 数组，每项含 `url`, `healthy`, `last_success`, `last_failure`, `consecutive_failures`, `success_total`, `failure_total`）；
  - `ClusterBundle`（11 项纯非敏感元数据）：`published`, `revision`, `bundle_id`, `issuer`, `key_id`, `issued_at`, `expires_at`, `policy_sha256`, `etag`, `size_bytes`, `published_at`。
- **Console UI `OUROBOROS v6.0` 纯 DOM 安全面板**：
  - `page.html` 标题与页脚升级至 **`OUROBOROS v6.0`**，顶部主导航新增 6 枚标签中的 **`<button class="nav" data-to="cluster">联邦集群与策略面</button>`** 与 **`<section id="cluster">`**，全量坚守零 `http://`/`https://`、零内联 `style=`、零 `on*=` 事件红线；
  - `app.js` 集群面板逻辑完整包裹在 `// === BEGIN CLUSTER PLANE MODULE ===` 与 `// === END CLUSTER PLANE MODULE ===` 之间，受 `internal/console/console_test.go` 自动化静态审计守护：**严格零 `innerHTML`、零 `.style.`、零 `foreignObject`、零 `<image`、零 `.onclick`/`.onchange`/`.oninput`/`.onsubmit`**，100% 使用 `createElement` + `textContent` + `replaceChildren` + `addEventListener` 渲染；离线 ARTEX 回放模式通过 `buildOfflineClusterState()` 安全呈现默认单机态。

### 3.5 `ouroboros doctor` 可选第 8 项 `signed_bundle_audit`

`internal/doctor`（`Version = "v6.0.0"`、`DefaultExpectedMetricFamilies = 60` 保持不变，新增 `DefaultBundleWarnWindow = 24 * time.Hour`）在 `Options` 与 CLI `ouroboros doctor` 中新增 `-bundle-file` 与 `-bundle-key-file`（源码：[`internal/doctor/doctor.go`](../internal/doctor/doctor.go)）：

- **100% 向后兼容约定**：当 `BundleFile == ""` 且 `BundleKeyFile == ""` 时，`doctor.Run` **严格仅输出原有的 7 项检查**（`scenario_opsec` .. `live_console_probe`），不破坏任何既有脚本、测试与 `BenchmarkDoctorRun` 基线；
- **指定任一参数时追加第 8 项 `signed_bundle_audit`**：
  1. 仅指定其一 → `FAIL`（`bundle_file and bundle_key_file must both be provided together`）；
  2. `bundle.LoadKeyFile`（校验 `0600`、拒符号链接、`defer clear(key)` 内存擦除）→ `bundle.ReadFile` → `bundle.Verify(raw, {Key, Now})`；
  3. 深度载荷自证：`edge.LoadPolicyBytes(verified.PolicyBytes)` 与（若含场景）`scene.Compile(verified.ScenarioBytes)`；
  4. 过期轮换预警：若签名包配置了 `expires_at` 且距 `now` 剩余时间 **`< 24h`（`DefaultBundleWarnWindow`）**，返回 **`WARN`**（`Passed = true`，提示 `bundle expires within 24h0m0s; rotate soon`）；否则返回 **`PASS`**；
  5. 输出 `Detail` 仅含安全元数据（`bundle_id`, `revision`, `key_id`, `issuer`, `virtual_patches`, `shadow_diverts`, 可选 `scenario=verified`），全程经 `redactSecret(..., key)` 双重防密钥回显。

---

## 4. 支柱三：`ouroboros-edge v6.0.0` 远程签名策略拉取与防回滚原子热更新

为解决大规模分布式边缘网关集群的策略分发难题，`ouroboros-edge v6.0.0` 新增后台异步拉取器 `BundlePuller`（[`internal/edge/puller.go`](../internal/edge/puller.go)）与代理端防回滚热切换方法 `Proxy.ApplyBundleBytes`（[`internal/edge/proxy.go`](../internal/edge/proxy.go)），在保证 **Fail-Open 零阻断** 与 **Fail-Safe 保旧策略** 的同时，严格维持 Import DAG 边界（**`internal/edge` 仅新增依赖 `internal/bundle`，绝不导入 `internal/federation`**）。

### 4.1 三种 CLI 启动组合与参数校验（`cmd/ouroboros-edge serve`）

`cmd/ouroboros-edge`（`v6.0.0`）100% 保留 `-plan` 兼容并新增 3 项参数（源码：[`cmd/ouroboros-edge/main.go`](../cmd/ouroboros-edge/main.go)）：

| 新增参数 | 默认值 | 取值与配对约束 |
| :--- | :--- | :--- |
| `-policy-url` | `""`（关闭） | 远程签名策略包 URL（仅允许 `http://` 或 `https://`，禁 userinfo/opaque/fragment/控制字符）；**与 `-policy-key-file` 严格互为必选配对**，缺一立即报错并退出 `2` |
| `-policy-key-file` | `""`（关闭） | `0600` 非符号链接 HMAC 密钥文件（`32..128 B`，经 `bundle.LoadKeyFile` 校验，非法退 `1`） |
| `-policy-poll` | `30s`（`DefaultBundlePollInterval`） | 周期轮询间隔，合法范围 **`1s..24h`**（`MinBundlePollInterval..MaxBundlePollInterval`），越界退 `2` |

**三种生产启动模式矩阵**：

| 启动模式 | CLI 参数组合 | 启动行为与策略生效逻辑 |
| :--- | :--- | :--- |
| **模式 1：纯本地策略** | 仅 `-plan <file\|dir>` | 100% 延续 v5.x 原行为：启动即加载本地 `defense-plan.json`，支持 `SIGHUP` 与回环 `POST /edge/reload` 热重载 |
| **模式 2：纯远程签名拉取（Fail-Open 起步）** | `-policy-url <url> -policy-key-file <key>`（无 `-plan`） | 代理以内置默认 Fail-Open（`nil` 策略）立刻启动并放行生产流量，**绝不因远端发布源暂时不可达而阻断进程启动**；`BundlePuller.Start(ctx)` 在后台立即发起首拉，首拉验签通过即原子激活策略 |
| **模式 3：本地兜底 + 远程热覆盖（推荐生产）** | `-plan <file\|dir> -policy-url <url> -policy-key-file <key>` | 启动时先由本地 `-plan` 提供初始防护基线（保留本地 `SIGHUP` 重载），后台首拉成功后由高版本签名包原子覆盖接管；后续每次远程版本递增均以 `StrictGreater` 自动热更新 |

### 4.2 `BundlePuller` 零耦合鉴权、304 与无 ETag 静态源 SHA-256 静默去重

`BundlePuller` 专为异构分发源设计——既可直连 `ouroboros serve -fed-listen` 的 `GET /federation/bundle`，也可无缝对接 Nginx / S3 / 对象存储静态托管的签名包文件：

- **6 行纯 stdlib HMAC GET 签名（`signBundleGET`）**：对 `"GET\n" + signPath + "\n" + unix_ts` 计算 `HMAC-SHA256(key, ...)`，自动附加 `X-Ouroboros-Fed-Timestamp` 与 `X-Ouroboros-Fed-Sig: sha256=<hex>`（与 `federation.Hub` 100% 互通；静态 HTTP 服务器直接忽略该扩展头透明无害）；
- **安全 HTTP 客户端约束**：`FetchTimeout` 默认 **`10s`**（`DefaultBundleFetchTimeout`），默认禁用重定向（`http.ErrUseLastResponse` 防 SSRF/凭据重定向泄露），所有网络 I/O 均在 `Proxy.reloadMu` 锁外完成；
- **`PullOnce(ctx)` 精确状态转移矩阵**：

| 拉取响应情形 | 指标计数变化 | 本地策略状态 | `OnEvent` 回调 |
| :--- | :--- | :--- | :--- |
| **每次进入 `PullOnce`** | `bundle_pulls++` | — | — |
| **命中 `If-None-Match` → `304 Not Modified`** | 无错误计数递增 | 保持现役策略（更新 `etag`） | `"not_modified"` |
| **网络超时 / DNS 失败 / 非 `200` 状态码（如 `401`/`404`/`503`）** | **`policy_reload_errors++`**（**绝不递增 `bundle_rejections`**） | 保持现役策略 | `"error"` |
| **`200 OK` 但响应体 `> 8 MiB`（`MaxBundleBytes`）** | **`bundle_rejections++` 且 `policy_reload_errors++`** | 保持现役策略 | `"rejected"` |
| **`200 OK` 且原始字节 SHA-256 与 `lastAppliedSHA256` 完全一致** | **无任何错误或拒绝递增**（防止无 ETag 静态服务器反复触发 `StrictGreater` 回滚误报！） | 保持现役策略（静默去重） | `"unchanged"` |
| **`200 OK` 且字节变化，交由 `Proxy.ApplyBundleBytes` 验签失败 / 过期 / `rev <= curRev` / 策略语法非法** | **`bundle_rejections++` 且 `policy_reload_errors++`** | **Fail-Safe 严格保留旧 `p.policy` 与旧 `p.bundleRevision` 丝毫不变** | `"rejected"` |
| **`200 OK` 且字节变化，7 步验签 + `StrictGreater` + `LoadPolicyBytes` 全通** | **`policy_reloads++`、`bundle_revision = rev`、`last_reload_unix` 更新** | **无锁原子替换 `p.policy.Store(pol)`**，更新 `etag` 与 `lastAppliedSHA256` | `"applied"` |

- **零 goroutine 泄漏生命周期**：`Start(ctx)` 启动单后台协程执行“立即首拉 + `time.Ticker(pollInterval)` 周期拉取”；返回的 `stop()` 通过 `sync.Once` 顺序执行 `cancel()` → `wg.Wait()` → `CloseIdleConnections()`，在 `go test -race` 下严格零泄漏。

### 4.3 `Proxy.ApplyBundleBytes` 锁序不变量与策略令牌前缀继承

- **零锁数据面与扁平更新锁序**：
  - 数据面 `Proxy.ServeHTTP` 每次请求仅执行一次完全无锁的 `p.policy.Load()`，热更新零停顿、零阻塞在途请求，也不重置 `VerdictCache`、`Breaker` 或 `BurstTracker`；
  - `ApplyBundleBytes(raw, key, now)` 仅在 `p.reloadMu` 临界区内执行纯 CPU 操作：`bundle.Verify(..., StrictGreater: true, MinRevision: curRev)` → `LoadPolicyBytes(verified.PolicyBytes)` →（若策略 `TokenPrefix == ""` 且签名包内嵌了 `ScenarioBytes`，自动提取场景 `token_prefix` 补齐）→ `p.ReloadPolicy(pol)` + `p.bundleRevision.Store(verified.Bundle.Revision)`；
  - **`p.reloadMu` 内绝不触碰网络 I/O、绝不获取 `breaker.mu` / `burst.mu` / `VerdictCache.mu`**，杜绝一切死锁与 AB-BA 锁倒置。
- **性能与模糊测试门禁**：
  - **Bench #61（`BenchmarkEdgeBundleVerifyAndApply-4`）**：真机实测完整验签 + 策略编译 + 场景前缀提取 + 原子热切换仅 **`40,953 ns/op`（`40.95 µs`）、`22,192 B/op`、`333 allocs/op`**；
  - **Fuzz #30（`FuzzEdgeBundleApply`）**：向 `Proxy.ApplyBundleBytes` 注入任意畸形字节、错密钥、过期包、回滚版本与非法策略，强断言每次失败后 `Policy()` 指针与 `BundleRevision()` 丝毫未变且 `BundleRejections` / `PolicyReloadErrors` 精确 `+1`。

### 4.4 Edge 新增 3 族 OpenMetrics（20 族 / 80 总族）与 2 条新告警（32 条总告警）

`GET /edge/stats` 在 `Stats` JSON 末尾新增 `bundle_revision`、`bundle_pulls`、`bundle_rejections` 三项字段；`GET /edge/metrics`（[`internal/edge/metrics.go`](../internal/edge/metrics.go)）同步扩展至精确 **20 指标族 / 20 条固定低基数序列**（预分配 `5120 B` 缓冲，实测 `BenchmarkEdgeRenderMetrics-4` 仅 **`2,418 ns/op`, `5,376 B/op`, `1 alloc/op`**），全栈总计 **60 Core (66 序列) + 20 Edge (20 序列) = 80 族 / 86 序列**：

| 序号 | Edge 指标名 | 类型 | 同源 `Stats` 字段 | 监控语义 |
| :-: | :--- | :---: | :--- | :--- |
| **#18** | `ouroboros_edge_bundle_revision` | `gauge` | `bundle_revision` | 当前已激活签名策略包的单调修订号（未应用任何签名包时为 `0`） |
| **#19** | `ouroboros_edge_bundle_pulls_total` | `counter` | `bundle_pulls` | 边缘拉取器累计执行的远程签名包拉取次数 |
| **#20** | `ouroboros_edge_bundle_rejections_total` | `counter` | `bundle_rejections` | 因签名错误、摘要篡改、过期、回滚、超 8 MiB 或内嵌策略非法被拒收的累计次数 |

[`deploy/prometheus/alerts.yml`](../deploy/prometheus/alerts.yml) 同步新增 2 条边缘签名包告警规则（仅引用 80 族内真实指标），全仓总计 **32 条告警（17 主动防御 + 5 遥测健康 + 10 边缘与抓取健康）**：

| 告警名称 | 级别 | 持续 (`for`) | PromQL 表达式 | 处置建议 |
| :--- | :---: | :---: | :--- | :--- |
| **`OuroborosEdgeBundleRejected`** | `critical` | `0m` | `increase(ouroboros_edge_bundle_rejections_total[5m]) > 0` | 边缘网关捕获签名篡改、过期、回滚或畸形策略包并已在 Fail-Safe 模式下保旧策略拒收；立即排查分发源完整性并用 `ouroboros-bridge verify-bundle` 核验 |
| **`OuroborosEdgeBundleSyncError`** | `warning` | `2m` | `(ouroboros_edge_bundle_pulls_total > 0 and ouroboros_edge_bundle_revision == 0) or (increase(ouroboros_edge_bundle_pulls_total[5m]) > 0 and increase(ouroboros_edge_policy_reload_errors_total[5m]) > 0)` | 边缘持续拉取超过 2 分钟仍未生效任何版本或反复拉取/重载报错；检查 `-policy-url` 连通性、`0600` `-policy-key-file` 与联邦 `GET /federation/bundle` 可用性 |

---

## 5. 端到端全链路实操手册（从签发到集群零停机升级）

以下完整命令链可直接在生产预演或本地 Linux 主机执行（全部使用 `0600` 权限密钥）：

```bash
# 1. 准备三枚 0600 高熵密钥（Console Bearer、联邦裁决 HMAC、策略签名包 HMAC；后两者可独立亦可复用）
umask 077
openssl rand -hex 32 > ./console.key
openssl rand -hex 32 > ./fed.key
openssl rand -hex 32 > ./bundle.key
chmod 0600 ./console.key ./fed.key ./bundle.key

# 2. 编译预渗透防御产物并执行 8 项 Preflight 与 Drift 漂移审计
./ouroboros-bridge compile \
  -bundle internal/bridge/testdata/sample.bundle.json \
  -nodes dmz-node-a,dmz-node-b \
  -out ./out/defense
./ouroboros-bridge preflight -dir ./out/defense -json
./ouroboros-bridge drift -plan ./out/defense/defense-plan.json -scenario ./out/defense/scenario.json -json

# 3. 签发 rev=1 签名策略包（内嵌 scenario.json + 72h 有效期）并离线强验签（退出码 0）
./ouroboros-bridge sign-bundle \
  -plan ./out/defense \
  -scenario ./out/defense/scenario.json \
  -key-file ./bundle.key \
  -revision 1 \
  -issuer secops-release-ci \
  -ttl 72h \
  -out ./out/signed-bundle.json

./ouroboros-bridge verify-bundle \
  -in ./out/signed-bundle.json \
  -key-file ./bundle.key \
  -min-revision 1 \
  -json

# 4. 运行 ouroboros doctor 全套 8 项审计（含可选第 8 项 signed_bundle_audit）
./ouroboros doctor \
  -scenario ./out/defense/scenario.json \
  -key-file ./console.key \
  -fed-key-file ./fed.key \
  -plan ./out/defense/defense-plan.json \
  -dir ./out/defense \
  -bundle-file ./out/signed-bundle.json \
  -bundle-key-file ./bundle.key \
  -json

# 5. 启动核心节点：开启联邦监听 (-fed-listen) + 独立密钥签名包托管 (-bundle-file/-bundle-key-file) + Console UI v6.0
./ouroboros serve \
  -scenario ./out/defense/scenario.json \
  -listen 127.0.0.1:8080 \
  -console 127.0.0.1:8081 \
  -key-file ./console.key \
  -fed-listen 127.0.0.1:8444 \
  -fed-key-file ./fed.key \
  -node-id dmz-node-a \
  -bundle-file ./out/signed-bundle.json \
  -bundle-key-file ./bundle.key &
CORE_PID=$!

# 6. 启动边缘代理：本地 -plan 兜底 + 每 15s 拉取联邦签名包并防回滚热更新（20 族 /edge/metrics）
./ouroboros-edge serve \
  -listen 127.0.0.1:8000 \
  -origin http://127.0.0.1:9000 \
  -decoy http://127.0.0.1:8080 \
  -plan ./out/defense \
  -policy-url http://127.0.0.1:8444/federation/bundle \
  -policy-key-file ./bundle.key \
  -policy-poll 15s \
  -console http://127.0.0.1:8081 \
  -key-file ./console.key \
  -admin 127.0.0.1:8001 &

# 7. 查询集群指挥面 API (/control/cluster) 与边缘 20 族 OpenMetrics
curl -sS -H "Authorization: Bearer $(cat ./console.key)" http://127.0.0.1:8081/control/cluster | jq .
curl -sS http://127.0.0.1:8001/edge/metrics | grep '^ouroboros_edge_bundle_'

# 8. 零停机升级至 rev=2：原子落盘新签名包并向核心节点发送 SIGHUP，Edge 将在下一轮询自动热切换
./ouroboros-bridge sign-bundle \
  -plan ./out/defense \
  -scenario ./out/defense/scenario.json \
  -key-file ./bundle.key \
  -revision 2 \
  -issuer secops-release-ci \
  -ttl 72h \
  -out ./out/signed-bundle.json
kill -HUP "$CORE_PID"
```

---

## 6. 架构契约、Import DAG 与真机实测门禁汇总

Ouroboros v6.0.0 严格维持无环分层架构与零外部依赖底座：

- **Import DAG 严格无环**：
  - **Layer-0 纯 stdlib 叶包（零 `internal/*`）**：`config`、**`internal/bundle`（NEW，零 `regexp`、零 `os/exec`）**、**`internal/federation`（保持零 `internal/*`）**、`internal/forensics`、`internal/safejson`、`internal/server`、`internal/tlsfp`；
  - **`internal/console`**：仅依赖 `internal/engine` 与 `internal/replay`（**零 `internal/federation`、零 `internal/bundle`**）；
  - **`internal/edge`**：仅新增依赖 `internal/bundle`（**零 `internal/federation`**）；
  - **`internal/bridge`** 与 **`internal/engine`**：保持零 `bundle`/`federation`/`edge` 导入；
  - **`internal/doctor` / `cmd/ouroboros` / `cmd/ouroboros-bridge` / `cmd/ouroboros-edge`**：仅按需引入 `internal/bundle`。
- **本次真机全量验证基线（`go1.24.3`, `Xeon 8581C`, 4 vCPU）**：
  - `go test -race -count=1 ./...`：**30/30 有测包 100% PASS**；
  - 全仓 Go 微基准：**21 包 / 61 项**——新增 **Bench #60 `BenchmarkBundleSignVerify-4`**（`31,955 ns/op` / `31.96 µs`, `15,989 B/op`, `251 allocs/op`）与 **Bench #61 `BenchmarkEdgeBundleVerifyAndApply-4`**（`40,953 ns/op` / `40.95 µs`, `22,192 B/op`, `333 allocs/op`），`BenchmarkEdgeRenderMetrics-4` 扩展至 20 族仍保持 **`2,418 ns/op`, `5,376 B/op`, `1 alloc/op`**；
  - 全仓原生 Go `func Fuzz*`：**30 项（跨 20 包）**——新增 **Fuzz #29 `FuzzBundleVerify`**（`internal/bundle`）与 **Fuzz #30 `FuzzEdgeBundleApply`**（`internal/edge`）；
  - `ouroboros-sim v6.0.0` 18 项快测：**`5,353.30 req/s`、`ADCR = 4,392.48×`、`18/18` 全通**；`-gauntlet` 5 原型演练场：**`80.31 ms`、`Grade = A+`**；
  - 全栈可观测性：**60 Core (66 序列) + 20 Edge (20 序列) = 80 OpenMetrics 族 / 86 序列**、**32 条 Prometheus 告警**、**Console UI v6.0**、全部 5 枚 CLI 与 `deploy/` 14 份编排清单统一同步至 **`v6.0.0`**。

---

## 7. 相关文档

- **v8.1.0 后续演进：纯 Go Modbus-TCP ICS/OT 工控 PLC 有线诱饵（`internal/modbusdecoy`, 第 40 包, 零出站拨号 AST 静态证明, `-modbus-listen` `:502` / 非 root `:1502`, Channel 42 `ChannelModbus` `"modbus"`, 第 15 路解耦有线 / +SSH 16 路, MBAP `<= 260 B` 先检后分配防 OOM, 9 项 Function Codes 含 `0x03 [400..447]` 48 寄存器 Ch42 维护令牌块与 `0x2B/0x0E` 7 项世界品牌设备指纹, `0x10` 反向跨通道回兑 + `defer clear()` 清零, 零跨连接持久/扇出, LIFO `defer`, `/.env` 保持 16 令牌零轮转预算增量追加 `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID` & K8s Secret `modbus_plc_endpoint`/`modbus_unit_id`, `T1213` + `/modbus/device-id -> T1592` + `/modbus/write -> T1190` + `T1078` 零误触 `T1530`/`T1610`, Timeline `collection` 阶段, Core `#77 ouroboros_modbus_probes_total`, 告警 `#48 OuroborosModbusDecoyProbed`, Fuzz #49, Bench #80 `67.92 µs/op`）与纯 Go MITRE ATT&CK Navigator Layer v4.5 双端互操作导出（离线 Layer-0 `internal/forensics/navigator.go` `ouroboros forensics -format attack-navigator` 第 13 种格式 + 在线第 23 控制面端点 `GET|HEAD /control/export/attack-navigator.json` 6 阶流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-Navigator-Techniques`/仅 `GET 200` 无锁递增 `#78`, `ouroboros-attack-navigator-v1` + 官方 Layer v4.5 14 项冻结 MITRE ATT&CK v15.1 + 确定性 `1..100` 计分与 4 档色阶 + `ValidateAttackNavigator` + Console UI `OUROBOROS v8.1` 第 5 处严格 CSP 审计模块内置 `#exportNavigator` + Core `#78 ouroboros_navigator_exports_total` + 告警 `#49 OuroborosNavigatorExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #50, Bench #81 `72.16 µs/op / 87.94 MB/s`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 后续演进：纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 第 39 包, 零出站连接 AST 静态证明, Channel 40 `ChannelNATS` `"nats"`, `MaxLineBytes=8 KiB`/`MaxPayloadBytes=64 KiB` 先检后分配防 OOM, `CONNECT` 扫描后 `defer clear()` 清零, 零正则 `ValidSubject`/`MatchSubject` 5 品牌主题 Ch40 三形态, `PUB`/`HPUB` 零持久化零扇出, LIFO `defer`, `/.env` 第 16 枚 `NATS_URL` & K8s Secret `nats_url`, `-nats-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#75 ouroboros_nats_probes_total`, 告警 `#46 OuroborosNATSDecoyProbed`, Fuzz #47, Bench #78 `137.45 µs/op`）与纯 Go OCI Container Registry v2 镜像仓库蜜罐面 C9（`internal/site/registry_decoy.go`, Channel 41 `ChannelRegistry` `"registry"`, C5 收窄纯 Docker Engine 5 路由零冲突拆迁, 5 组 OCI Distribution Spec v1.1 路由放行 `/v2/_search` 与 `/registry/v2/_catalog`, 确定性 USTAR `.tar.gz < 2 KiB` Manifest/Config/Layer/`diff_ids` 字节级 SHA-256 100% 自洽, K8s Secret `oci_registry_url`/`oci_registry_token`, 5 步兼容判定序, `T1530` + `T1213` 零 `T1610`, Core `#76 ouroboros_registry_probes_total`, 告警 `#47 OuroborosRegistryDecoyProbed`, Fuzz #48, Bench #79 `74.80 µs/op`）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 后续演进：纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 第 38 包, 零出站连接 AST 静态证明, Channel 39 `ChannelKafka` `"kafka"`, 9 大 API 状态机 + KIP-511 `ApiVersions` + Castagnoli CRC32-C RecordBatch v2 61B 头 + PLAIN/SCRAM 内存扫描 `clear()` 清零 + 零持久化零扇出 + LIFO `defer`, `-kafka-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#73 ouroboros_kafka_probes_total`, 告警 `#44 OuroborosKafkaDecoyProbed`, Fuzz #45, Bench #76 `93.53 µs/op`）与纯 Go OASIS SARIF 2.1.0 主动防御标准互操作导出（离线 `internal/forensics/sarif.go` `ouroboros forensics -format sarif` 第 12 种格式 + 在线第 22 控制面端点 `GET|HEAD /control/export/sarif.json` 6 级流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-SARIF-Results`/仅 `GET 200` 递增 `#74`, `ouroboros-sarif-v1` + 8 规范规则 `OURO-001`..`OURO-008` + 14 项冻结 MITRE ATT&CK v15.1 + `MaxSARIFResults=1024` + 离线/在线 `OURO-003` 同构判定 + `ValidateSARIF` + Console UI `OUROBOROS v7.3` 第 5 处严格 CSP 审计模块内置 `#exportSARIF` + Core `#74 ouroboros_sarif_exports_total` + 告警 `#45 OuroborosSARIFExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #46, Bench #77 `2.62 ms/op / 87.92 MB/s`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 后续演进：纯 Go MongoDB Wire Protocol (OP_MSG / OP_QUERY / OP_REPLY) 与 BSON 1.1 文档库线缆诱饵（`internal/mongodecoy`, 第 37 包, 零出站拨号 AST 静态证明, Channel 38 `ChannelMongo`）与确定性自主 AI 智能体行为指纹及自主度评分画像器（`internal/engine/profile.go` `ouroboros-agent-profile-v1` + `GET|HEAD /control/agent-profiles` 6 级流水线/60 req 10s/弱 ETag 304 + Console UI `OUROBOROS v7.2` 第 7 处严格 CSP 审计模块 `#agentProfilerPanel` / `.apW0`..`.apW10` 零 `.style.` + Core `#71`/`#72` + 告警 `#42`/`#43`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 后续演进：纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 第 36 包, 零出站拨号 AST 静态证明, Channel 37 `ChannelSOCKS`）与纯 Go 零重构虚拟补丁及主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations` 6 级流水线/60 req 10s/ETag 304 + Console UI `OUROBOROS v7.1` 第 6 处严格 CSP 审计模块 `#openMitigations`/`#mitigationDrawer`；编译输出 `nginx`/`envoy`/`k8s-netpol`/`modsec`）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 后续演进：纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 第 35 包, Layer-0 纯 stdlib 叶包；`/control/cluster` 新增 `siem` 实时状态字段）与密码学签名事件取证归档包（`ouroboros-evidence-v1`、`GET|HEAD /control/incident-bundle.tar.gz`、`ouroboros forensics -format bundle` 与 `ouroboros verify-evidence`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 后续演进：纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy` + Channel 35）与 C8 AI Agent 认知陷阱与 A2A/LLMs 发现面（`internal/site/agent_trap.go` + Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 后续演进：纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy` + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 后续演进：纯 Go 7 格式离线金丝雀诱饵资产生成器（`internal/canary` + Channel 33）与 OASIS TAXII 2.1 只读威胁情报服务端（`GET /control/taxii2/*`）**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 后续演进：纯 Go AMQP 0-9-1 消息队列诱饵（`internal/amqpdecoy`）、C7 合成 Elasticsearch/OpenSearch 搜索集群诱饵与第 14 项 ATT&CK `T1530`**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- 全仓最新 **31 包 / 81 项微基准**、`ouroboros-sim v8.1.0` **35 项快测（含 `-modbus`/`-navigator`，`352.35 ms` / `4,722.61 req/s` / `avg_est_adcr=4,581.67×`）**与 `-gauntlet` 5 原型 **15 路解耦有线诱饵（15/15，+ SSH 共 16 路，33 实兑通道，Grade `A+`，`110.35 ms`）**实测计分卡详见 [量化性能基准报告](benchmarks.md)。
- Fail-Open 边缘代理全量特性、`Authorization: ApiKey` 提取、Per-IP 突发分流与 **20 族** `/edge/metrics` 详见 [Fail-Open 边缘代理指南](edge-proxy.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦与 **14 项** MITRE ATT&CK / **13 格式（含 `attack-navigator` 与 `sarif`）**离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- `ouroboros-bridge` 全子命令（含 `compile`/`diff`/`preflight`/`drift`/`mitigate`/`feedback`/`sign-bundle`/`verify-bundle`）与 `ouroboros-sim` **35 项快测（含 `-modbus`/`-navigator`）**详见 [Bridge 与 Sim 指南](bridge.md)。
- `ouroboros doctor` 默认 7 项与可选第 8 项 `signed_bundle_audit`（默认期望 **78 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- Console UI **`OUROBOROS v8.1`**（**23 控制面端点含 `/control/export/attack-navigator.json` + 7 处严格 CSP 审计模块 + `#exportNavigator` + `#exportSARIF` + `#agentProfilerPanel` 自主 AI 画像面板 + `#openMitigations` 虚拟补丁抽屉 + 一键签名取证包下载 + SIEM 实时状态面板 + 杀伤链时间线 Tab + `#openTaxii` TAXII 2.1 抽屉 + 27 协议卡 + 31 规范协议图谱 + 14 项冻结 ATT&CK + 7 大导航视图**）、**98 族 OpenMetrics（104 序列：Core 78 族 84 序列 + Edge 20 族 20 序列）**与 **49 条 Prometheus 告警（29+10+10）**详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **40/40 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**严格无环 Import DAG 与三级锁序详见 [系统架构与包契约](architecture.md)。
- 自主攻击智能体 5 原型 **15 路解耦有线（+ SSH 共 16 路）**演练场与纯 SVG 攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- 严格安全边界、CSP 静态审计红线与 **50 项 Fuzz（跨 31 包）**详见 [安全边界与合规](../SECURITY.md)。
