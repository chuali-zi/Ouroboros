# Ouroboros 核心技术创新总纲与落地矩阵（v5.1.0 已交付 vs 后续演进）

> **文档定位**：Ouroboros（衔尾蛇）核心技术与工程创新的总索引，收口卷一（[核心主动防御欺骗与遥测机制](./01-deception-mechanics.md)，8 项）与卷二（[边缘编排、策略编译器与闭环治理](./02-edge-orchestration-and-bridge.md)，7 项）及 **v3.0.0–v5.1.0 全栈交付能力（纯 Go RFC 4511 LDAPv3 ASN.1 BER 企业目录诱饵、Memcached ASCII 缓存诱饵、MySQL Protocol v10 线缆诱饵、Docker Engine & OCI Registry v2 容器逃逸诱捕面、部署安全与 OpSec 7 项自检审计引擎 `ouroboros doctor`、原生 TLS ClientHello JA4 被动指纹、RFC 6455 WebSocket 双向诱捕与 `GET /mcp` Streamable HTTP SSE、24/7 有界日志自动轮转与 Webhook 退避重试、`ouroboros-sim` 17 项 CI/CD 基线回归闸门、SMTP 凭据诱捕与零外发黑洞、Edge 原生 TLS 与多诱饵高可用池、Forge 五格式 HAR/Access Log 与语义 `diff`、Bridge `-nodes` 联邦拓扑编译与 8 项 `preflight`、多节点 HMAC 联邦裁决网、认知摩擦与合成 AI 网关/RAG、12 项 ATT&CK 离线取证、数据面与外带 DNS 诱捕、循环迷宫及 SOC 导出）**，明确界定 **Ouroboros v2.0.0–v5.1.0 已交付能力** 与后续深化方向。  
> **关联文档**：[产品总览](../../README.md) · [数据面、目录/缓存与邮件凭据诱捕手册](../data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](../mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](../tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](../federation-and-forensics.md) · [外带 DNS 与迷宫手册](../dns-and-labyrinth.md) · [可观测性与生产部署手册](../observability-and-deploy.md) · [量化性能基准报告](../benchmarks.md) · [离线五格式场景编译器（ouroboros-forge）](../forge.md) · [Fail-Open 边缘代理（ouroboros-edge）](../edge-proxy.md) · [多协议 MTD 与 STIX 2.1 指南](../polyglot-mtd.md) · [Bridge 与 Sim 工程指南](../bridge.md) · [系统架构与包契约](../architecture.md) · [欺骗面与因果循环](../deception-design.md) · [全景技术调研百科](../landscape/README.md) · [安全边界与合规](../../SECURITY.md)

---

## 1. 创新体系总览：双卷协同与零依赖五二进制底座

面对以 ARTEX、CyberStrikeAI、ZHUYIN V4.5 为代表的自主进攻型 AI Agent 框架（AOFs），Ouroboros 围绕两条主线沉淀了核心原创机制，并在 **v5.1.0** 形成统一版本的 **5 枚纯 Go 1.22 零依赖二进制**（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`）、**28/28 有测试覆盖 Go 包**与 RFC 4511 LDAPv3、Memcached ASCII、MySQL v10、Docker/OCI 容器逃逸诱捕、`ouroboros doctor` 自检审计、原生 TLS JA4、双向 WebSocket、24/7 韧性遥测、跨节点联邦、认知摩擦、全协议诱捕、高可用边缘及离线取证一体化主动防御平台：

- **卷一 · 诱捕物理内核、LDAPv3 目录、Memcached 缓存、MySQL v10、Docker/OCI 容器 API、TLS JA4、WebSocket、认知摩擦、AI 网关与数据/邮件/外带遥测（[`01-deception-mechanics.md`](./01-deception-mechanics.md)，创新 #1–#8）**：在 v2.5.0–v5.0.0 交付全协议矩阵的基础上，**v5.1.0** 交付：
  1. **纯 Go RFC 4511 LDAPv3 ASN.1 BER 企业目录诱饵（`internal/ldapdecoy/` + `-ldap-listen`）**：零 `internal/engine`/`regexp`/`os/exec` 依赖、`MaxPacketBytes = 32 KiB` / `MaxBERDepth = 8` / `MaxBERElements = 256`（分配前拒 `0x80` 不定长与 `numOctets > 4`，实测 `1,905 ns/op`）、Simple/SASL Bind 验签（`0`/`7`）、RootDSE 与 3 条品牌化目录 Entry 幂等签发 **`ChannelLDAP = 26`**（`"ldap"`）、写操作恒返 `50`、StartTLS 恒返 `52`、`/.env` `LDAP_URL` 与 K8s `ldap_url` 跨协议投放，新增 MITRE ATT&CK 第 12 项 **`T1087.002`（`Account Discovery: Domain Account`）**；
  2. **纯 Go Memcached ASCII 缓存诱饵（`internal/memcacheddecoy/` + `-memcached-listen`）**：零 `internal/engine`/`regexp`/`os/exec` 依赖、`MaxLineBytes = 4096` / `MaxValueBytes = 16 KiB` 分配前拒超长与二进制 `0x80`（实测 `330.3 ns/op, 3 allocs`）、8 个确定性品牌键（5 敏感 + 3 常规）、敏感键幂等签发 **`ChannelMemcached = 27`**（`"memcached"`）、`16 KiB` 零共享状态污染黑洞、`ClientTag` 零令牌泄露并发隔离、`/.env` `MEMCACHED_ADDR` 与 K8s `memcached_addr` 跨协议投放；全仓 HoneyToken 通道扩展至 **27 个（`1..27`，unknown=`28`）**、Core OpenMetrics 扩展至 **57 指标族 / 63 条固定低基数序列**。
- **卷二 · 部署安全自检（`ouroboros doctor`）、24/7 韧性运维、高可用原生 TLS 边缘、CI/CD 基线回归闸门、联邦编排与 12 项 ATT&CK 离线取证（[`02-edge-orchestration-and-bridge.md`](./02-edge-orchestration-and-bridge.md)，创新 #9–#15 + v3.0.0–v5.1.0 平台交付）**：在多节点 HMAC 联邦、24/7 日志轮转、原生 TLS Edge、Forge 五格式、Bridge `-nodes` 拓扑编译与 `ouroboros doctor` 7 项自检基础上，**v5.1.0** 全面同步升级：
  1. `internal/doctor` 升级 **`Version = "v5.1.0"`** 与 **`DefaultExpectedMetricFamilies = 57`**（全 7 项实测 `1.67 ms/op`）；`internal/forensics` 扩展至 **12 项 ATT&CK（+`T1087.002`、`T1213` 增认 `memcached_decoy`）**；
  2. **`ouroboros-sim v5.1.0` 全开 17 项专项（新增 `-ldap` 与 `-memcached`）**、`Console UI v5.1`（**15 格态势条**）、**72 族 / 78 序列 OpenMetrics**、**26 条 Prometheus 告警规则（14+5+7）**、`OCSFProductVersion = "v5.1.0"`、**18 包 54 项微基准**与全仓 **24 个原生 Go `func Fuzz*`（跨 17 包）**。

全部创新在主仓中严守五条不可妥协的工程不变量：
1. **Go 1.22 纯标准库零第三方依赖**（`go.mod` 零 `require`、零 CGO），免疫中间件供应链投毒。
2. **零运行时 LLM、零真实容器、零真实命令执行（零 `os/exec`）、零开放邮件中继、零缓存状态污染**，所有目录/缓存/数据面、容器 API、AI 网关/RAG 与 WebSocket 均纯内存微秒级确定性合成。
3. **常数有界内存、严格三级锁序与严格无环 Import DAG**（`Campaign.serial` → `Store.mu` → 锁外独立锁，绝不嵌套；`internal/tlsfp`/`federation`/`forensics` 为纯 Go 标准库叶包；`internal/bridge` 零依赖 `internal/edge`；`internal/redisdecoy`/`pgdecoy`/`mysqldecoy`/`ldapdecoy`/`memcacheddecoy`/`dnsdecoy`/`smtpdecoy` 均零依赖 `internal/engine`/`regexp`/`os/exec`；`internal/doctor` 单向依赖 `internal/{bridge,edge,federation,scene,tlsfp}`）。
4. **封闭配置 Schema 兼容**（`internal/safejson` 严格限定 `[a-z_]` 键名、零 `null`、嵌套深度 $\le 12$、配置 $\le 32\text{ KiB}$，100% 向后兼容 `v1.0 / v2.0 / v2.5 / v3.0 / v3.1 / v3.2 / v3.3 / v4.0 / v4.1 / v4.2 / v5.0 -> v5.1.0`）。
5. **非破坏性防御、反放大、防 SSRF、防广播风暴与 Fail-Open 底线**（零 Hack-Back、Doctor 纯数字回环防 SSRF/DNS Rebinding、LDAP 写拒 `50`/MySQL 写拒 `1142`/PG 写拒 `42501`、Memcached `16 KiB` 零污染黑洞、双重防联邦广播风暴、UDP DNS 512B 反放大、SMTP 零外发、Edge 全池不可用才 Fail-Open 回源）。

```mermaid
flowchart LR
    subgraph Vol1["卷一: LDAPv3、Memcached、MySQL v10、Docker/OCI、TLS JA4、WebSocket 与全协议诱捕"]
        D1["v2.0-v5.0.0 已交付: OrgMesh + EpochWindow + MySQL v10 + Docker/OCI C5 + TLS JA4 + WS + GraphQL/Diag/SSH/Cloud/Redis/PG/DNS/Git & S3/AI/SMTP"]
        D2["v5.1.0 已交付: 纯 Go RFC 4511 LDAPv3 目录诱饵 (internal/ldapdecoy, ChannelLDAP=26, T1087.002, 1.91us)"]
        D3["v5.1.0 已交付: 纯 Go Memcached ASCII 缓存诱饵 (internal/memcacheddecoy, ChannelMemcached=27, 16KiB 黑洞, 330.3ns, 57 Core 指标族)"]
    end

    subgraph Vol2["卷二: Doctor 7项审计、24/7 韧性运维、原生 TLS 边缘池、联邦编排与 CI 基线闸门"]
        B1["v4.1.0-v5.1.0 已交付: ouroboros-bridge (-nodes + Preflight 8项) & ouroboros-forge (5格式 + diff)"]
        B2["v4.2.0-v5.1.0 已交付: ouroboros-edge (-tls-listen + 16节点一致哈希池 + L3/L4 Tarpit + 15 Edge 指标族)"]
        B3["v5.0.0-v5.1.0 已交付: ouroboros doctor (7项自检, 防SSRF + 57族 + 421, 1.67ms) & 12项 ATT&CK 取证"]
        B4["v5.1.0 已交付: ouroboros-sim CI回归闸门 (17项专项含 -ldap/-memcached) + 24 Fuzz + 54 Bench (28/28包)"]
    end

    B1 -->|"scenario.json + defense-plan.json + federation-mesh.json"| B2
    D2 --> D3
    D3 --> B3
    B3 -->|"上线前与运行期安全核验 + SSE 实时预热"| B2
    B4 -.->|"17项专项 + 基线回归闸门 + ADCR"| D2
```

---

## 2. v5.1.0 核心里程碑与全量技术创新矩阵

状态图例：
- **已交付于 v5.1.0**：在 Ouroboros v5.1.0 完整落地并通过 `go test -race ./...`（**28/28 包**）、全仓 **24 个原生 Go `func Fuzz*`（跨 17 包）**、**18 包 54 项微基准**与 `ouroboros-sim v5.1.0` 全开 **17 项专项**及 `-compare` 回归闸门验收。
- **已交付于 v5.0.0** / **v4.2.0** / **v4.1.0** / **v4.0.0** / **v3.3.0** / **v3.2.0** / **v3.1.0** / **v3.0.0** / **v2.5.0** / **v2.0**：已在对应里程碑完整落地并在 v5.1.0 持续演进。

### 2.0 v3.0.0–v5.1.0 平台级核心交付总表

| 核心能力 | 状态 | 实现包与权威指南 |
| :--- | :---: | :--- |
| **纯 Go RFC 4511 LDAPv3 ASN.1 BER 企业目录诱饵（`internal/ldapdecoy/`, `ChannelLDAP=26`, `T1087.002`）** | **已交付于 v5.1.0** | `internal/ldapdecoy/{ber,server}.go` + `internal/engine/ldap_memcached.go` + `cmd/ouroboros` `-ldap-listen`（零 `engine`/`regexp`/`os/exec`、`MaxPacketBytes=32 KiB`/`MaxBERDepth=8`/`MaxBERElements=256` 拒 `0x80` 不定长、Simple/SASL Bind 验签、RootDSE & 3 品牌 Entry 幂等签发 `ChannelLDAP=26`、写操作拒 `50`、StartTLS 返 `52`、`/.env` `LDAP_URL` & K8s `ldap_url`、STIX `"ldap-decoy"`、MITRE ATT&CK 第 12 项 **`T1087.002`**、`#56` 指标、`OuroborosLDAPDecoyProbed`、`FuzzLDAPBERParser` + 2 项微基准），详见 [数据面、目录/缓存与邮件凭据诱捕手册 §6](../data-decoys.md#6-rfc-4511-ldapv3-asn1-ber-企业目录诱捕器internalldapdecoy-v510) |
| **纯 Go Memcached ASCII 缓存诱饵（`internal/memcacheddecoy/`, `ChannelMemcached=27`）** | **已交付于 v5.1.0** | `internal/memcacheddecoy/{wire,server}.go` + `internal/engine/ldap_memcached.go` + `cmd/ouroboros` `-memcached-listen`（零 `engine`/`regexp`/`os/exec`、`MaxLineBytes=4096`/`MaxValueBytes=16 KiB` 分配前拒超长与 `0x80`、8 品牌键（5 敏感 + 3 常规）、敏感键幂等签发 `ChannelMemcached=27`、`16 KiB` 零污染黑洞、`ClientTag` 零令牌泄露并发隔离、`/.env` `MEMCACHED_ADDR` & K8s `memcached_addr`、STIX `"memcached-decoy"`、ATT&CK `T1213`、`#57` 指标、`OuroborosMemcachedDecoyProbed`、`FuzzMemcachedParser` + 2 项微基准），详见 [数据面、目录/缓存与邮件凭据诱捕手册 §7](../data-decoys.md#7-memcached-ascii-文本协议缓存诱捕器internalmemcacheddecoy-v510) |
| **纯 Go MySQL Protocol v10 线缆诱饵（`internal/mysqldecoy/`, `ChannelMySQL=24`）** | **已交付于 v5.0.0** | `internal/mysqldecoy/{wire,server}.go` + `internal/engine/mysql.go` + `cmd/ouroboros` `-mysql-listen`（零 `engine`/`regexp`/`os/exec`、`MaxPacketBytes=32 KiB` 拒 `0xFFFFFF`、`mysql_clear_password` + `ConnectAttrs._program_name` Worker 隔离、11 类写操作/CTE/`INTO OUTFILE` 拒 `1142 42000`、8 张敏感表真实 Text ResultSet 签发 `ChannelMySQL=24`、`#54` 指标、`OuroborosMySQLDecoyProbed`、`FuzzMySQLWireProtocol` + 2 项微基准），详见 [MySQL、容器 API 与 Doctor 自检手册 §2](../mysql-container-and-doctor.md#2-纯-go-mysql-protocol-v10-线缆诱饵internalmysqldecoy) |
| **Docker Engine & OCI Registry v2 容器逃逸诱捕面（C5 8 端点, `ChannelContainerAPI=25`, `T1610`）** | **已交付于 v5.0.0** | `internal/site/container_decoy.go` + `internal/site/site.go` + `internal/forensics/`（C5 路由 8 端点含 `/v2` 兼覆 `/v2/`、零真实容器零 `os/exec` 零反射、`POST /containers/create` `<=32 KiB` 触发 `container_escape_attempt` + `AdvanceDepth` + `201 Created` + `ChannelContainerAPI=25`、MITRE `T1610`、`#55` 指标、`OuroborosContainerAPIDecoyProbed`、`FuzzContainerAPIRequest` + `BenchmarkSiteContainerAPI`），详见 [MySQL、容器 API 与 Doctor 自检手册 §3](../mysql-container-and-doctor.md#3-docker-engine--oci-registry-v2-容器逃逸诱捕面internalsitecontainer_decoygo) |
| **部署安全与 OpSec 7 项自检审计引擎（`internal/doctor/` + `ouroboros doctor`）** | **已交付于 v5.0.0**（v5.1.0 升级 57 族） | `internal/doctor/doctor.go` + `cmd/ouroboros` `doctor`（固定 7 项：`scenario_opsec`、`console_key_perms`、`federation_key_perms`、`tls_cert_audit`、`edge_policy_audit`、`bridge_bundle_preflight`、`live_console_probe` 含纯数字回环 IP 防 SSRF/DNS Rebinding、**57 族指标核验**、`421 StrictAuthority` 探测，`ouroboros-doctor-v1` JSON + 文本报告，退出码 `0`/`1`/`2`，`BenchmarkDoctorRun` `1.67 ms/op`），详见 [MySQL、容器 API 与 Doctor 自检手册 §4](../mysql-container-and-doctor.md#4-部署安全与-opsec-自检审计引擎internaldoctor--ouroboros-doctor) |
| **纯 Go 原生 TLS ClientHello JA4 线缆指纹引擎（`internal/tlsfp/`）** | **已交付于 v4.2.0** | `internal/tlsfp/{ja4,listener,cert}.go` + `internal/server/server.go` + `cmd/{ouroboros,ouroboros-edge}` `-tls-listen`（纯 stdlib 叶包、真实 `*tls.Conn` 免疫 Slowloris、36B JA4 `773.5 ns/op`、`GenerateEphemeralCert` 零 OpSec 泄露、`LoadCertFiles` `0600`/TOCTOU、`FuzzTLSClientHelloJA4` + 2 项基准），详见 [TLS JA4、WebSocket 与 24/7 韧性手册 §2](../tls-ja4-and-websocket.md#2-纯-go-tls-clienthello-ja4-被动指纹引擎internaltlsfp) |
| **纯 Go RFC 6455 WebSocket 双向诱捕（`ChannelWebSocket=23`）与 `GET /mcp` Streamable HTTP SSE** | **已交付于 v4.2.0** | `internal/site/{ws,mcp,site}.go`（锁外 `Hijack()`、`426` 降级、分配前 `8 KiB` 校验 `101.1 ns/op, 1 alloc`、`ChannelWebSocket=23`、有界 3 帧 `GET /mcp` SSE、`FuzzWSFrameParser`），详见 [TLS JA4、WebSocket 与 24/7 韧性手册 §3](../tls-ja4-and-websocket.md#3-纯-go-rfc-6455-websocket-诱捕面与-get-mcp-streamable-http-sse) |
| **24/7 有界日志自动轮转（`0600` 原子换盘）与 Webhook 轻量退避重试** | **已交付于 v4.2.0** | `internal/engine/sinks.go` + `cmd/ouroboros` `-log-max-bytes`/`-log-max-backups`（`Lstat` 禁符号链接、`0600` `O_EXCL` 单后台协程、`#53` 指标；Webhook 重试 `50ms`/`150ms` 最多 2 次），详见 [TLS JA4、WebSocket 与 24/7 韧性手册 §4](../tls-ja4-and-websocket.md#4-247-有界遥测日志自动轮转与-webhook-轻量退避重试) |
| **`ouroboros-sim` 全开 17 项专项与 CI/CD 基线回归闸门（`-baseline-out` / `-compare`）** | **已交付于 v4.2.0**（v5.1.0 扩展 `-ldap` 与 `-memcached`） | `cmd/ouroboros-sim/{main,sim}.go`（全开 **17 项专项**，`4,955.40 req/s`, `ADCR = 3,863.74×`，原子 `0644` 基线比对），详见 [量化性能基准报告 §4](../benchmarks.md#4-ouroboros-sim-v510-全开-17-项专项并发回归实测与-cicd-回归闸门) |
| **RFC 5321/4954 ESMTP/SMTP 凭据诱捕与 32 KiB 零外发黑洞（`ChannelSMTP=22`）** | **已交付于 v4.1.0** | `internal/smtpdecoy/` + `internal/engine/smtp.go` + `cmd/ouroboros` `-smtp-listen`（`T1071.003`、`#50` 指标与 `OuroborosSMTPDecoyProbed`），详见 [数据面、目录/缓存与邮件凭据诱捕手册 §5](../data-decoys.md#5-rfc-53214954-esmtpsmtp-凭据与零外发黑洞诱捕器internalsmtpdecoy) |
| **Edge 多诱饵一致性哈希高可用池（`1..16` 节点）、原生 TLS 终结与 L3/L4 自适应分流 Tarpit** | **已交付于 v4.1.0–v4.2.0** | `internal/edge/` + `cmd/ouroboros-edge`（`-tls-listen`、0-alloc Jump Consistent Hash `17.78 ns/op`、5s 冷却故障转移、`-tarpit-* <= 5s`、15 族指标），详见 [Fail-Open 边缘代理指南](../edge-proxy.md) |
| **Forge 五格式场景编译（HAR 1.2 零密钥剥离 + 纯词法 Access Log）与语义 `diff`** | **已交付于 v4.1.0** | `internal/forge/{parse,diff}.go` + `cmd/ouroboros-forge`（5 格式零 `regexp`、`diff` 退出码 `0`/`1`/`2`），详见 [离线场景编译器指南](../forge.md) |
| **Bridge `-nodes` 多节点联邦拓扑编译（`federation-mesh.json`）与 8 项 `preflight`** | **已交付于 v4.1.0** | `internal/bridge/{mesh,emit,preflight}.go` + `cmd/ouroboros-bridge`（`ouroboros-mesh-v1`、`<= 16` 节点零密钥、8 项 `preflight`），详见 [Bridge 与 Sim 指南 §6.2](../bridge.md#62-多节点联邦拓扑编译compile--nodes-comma-listinternalbridgemeshgo) |
| **多节点 HMAC 威胁裁决联邦网（`ouroboros-fed-v1`）** | **已交付于 v4.0.0** | `internal/federation/` + `internal/engine/verdict.go`（纯 Go stdlib 叶包、8192/10m 零分配合并表 `53.92 ns/op`、双重防广播风暴），详见 [联邦裁决、AI 网关与离线取证手册 §1](../federation-and-forensics.md#1-多节点-hmac-威胁裁决联邦网internalfederation) |
| **认知摩擦自适应引擎（L0–L3）与合成内部 AI 网关 / 企业 RAG（`ChannelAIGateway=21`）** | **已交付于 v4.0.0** | `internal/engine/friction.go` + `internal/site/ai_gateway.go`（5 条零推理零反射路由、`<= 32 KiB`、`67.39 µs/op`），详见 [联邦裁决、AI 网关与离线取证手册 §2](../federation-and-forensics.md#2-认知摩擦自适应引擎与合成内部-ai-网关--rag-诱捕面) |
| **离线全链路取证与 12 项 MITRE ATT&CK 映射引擎（`ouroboros forensics`）** | **已交付于 v4.0.0**（v5.1.0 扩展 `T1087.002` 与 `memcached_decoy`） | `internal/forensics/` + `cmd/ouroboros forensics`（纯 Go stdlib 叶包、native + OCSF `2004` `v5.1.0` 流式解析 `32.67 MB/s`、**12 项 ATT&CK**、4 种确定性格式），详见 [联邦裁决、AI 网关与离线取证手册 §3](../federation-and-forensics.md#3-离线全链路取证与-12-项-mitre-attck-映射引擎internalforensics--ouroboros-forensics) |
| **外带 DNS 金丝雀（RFC 1035 UDP DNS）、深度 Git/S3 循环迷宫与 Redis/PG 数据面诱捕** | **已交付于 v3.2.0–v3.3.0** | `internal/{dnsdecoy,redisdecoy,pgdecoy}` + `internal/site/labyrinth.go`，详见 [外带 DNS 与迷宫手册](../dns-and-labyrinth.md) 与 [数据面、目录/缓存与邮件凭据诱捕手册](../data-decoys.md) |
| **原生 OpenMetrics（57 Core / 63 序列 + 15 Edge / 15 序列 = 72 族 / 78 序列）、Console UI v5.1 与 26 条告警** | **已交付于 v5.1.0** | `internal/engine/metrics.go` + `internal/console/`（**15 格态势条**）+ `internal/edge/metrics.go` + `deploy/prometheus/alerts.yml`（14+5+7=26 条规则），详见 [可观测性与生产部署手册](../observability-and-deploy.md) |
| **18 包 54 项微基准套件、24 个原生 Go `func Fuzz*` 与 28/28 有测 Go 包** | **已交付于 v5.1.0** | 18 包 `bench_test.go`（54 项）+ 24 个 `func Fuzz*` 跨 17 包 + **28/28 有测 Go 包** + `ouroboros-sim v5.1.0`（`4,955.40 req/s`, `ADCR = 3,863.74×`），详见 [量化性能基准报告](../benchmarks.md) |

### 2.1 卷一：核心主动防御欺骗与遥测机制（`01-deception-mechanics.md`，8 项）

| # | 创新名称 | 专著章节 | 当前状态 | Ouroboros v2.0–v5.1.0 已落地实现 | 后续演进深化方向 |
| :-: | :--- | :---: | :---: | :--- | :--- |
| **1** | **有限多主机企业拓扑（`OrgMesh`）、OpSec 净化与自动审计** | [卷一 · 创新一](./01-deception-mechanics.md) · [Doctor 手册](../mysql-container-and-doctor.md) | **已交付于 v5.0.0**（v5.1.0 覆盖 LDAP/Memcached） | `internal/scene/mesh.go` + `config/presets/` + `tlsfp.GenerateEphemeralCert` + `ouroboros doctor` 自动化 `scenario_opsec` 与 `tls_cert_audit` 零泄露审计 | 扩展 SNI 感知按域动态签发多证书映射与 ACME/Vault PKI 自动续期侧车 |
| **2** | **自适应渐进熵增、认知摩擦 L0–L3 与循环 S3 迷宫（`ProgressiveMeta` + `friction.go`）** | [卷一 · 创新二](./01-deception-mechanics.md) · [联邦与取证手册 §2](../federation-and-forensics.md#2-认知摩擦自适应引擎与合成内部-ai-网关--rag-诱捕面) | **已交付于 v4.0.0** | `ProgressiveMeta` + `internal/site/labyrinth.go` + `internal/engine/friction.go` 四级认知摩擦引擎 | 扩展跨响应面统一认知摩擦联动策略与可选 L3 侧车语义缓存键 |
| **3** | **多形态签名金丝雀包装器与自定义诱饵（Multi-Format HoneyTokens & `custom_lures`）** | [卷一 · 创新三](./01-deception-mechanics.md) | **已交付于 v5.1.0** | `internal/scene/token.go`：24B HMAC-SHA256 真核、全量 **27 通道**（`1..27`，新增 **`26=ldap`**, **`27=memcached`**，unknown=`28`）、4 形态编解码、独立序列空间与原大小写 DNS 提取 | 扩展掩码不透明 Cookie（`s1.<salt>.<XOR>`）、Ed25519 SSH 公钥注释包装 |
| **4** | **两阶段对数正态抖动整形与边缘 L3/L4 自适应分流 Tarpit** | [卷一 · 创新四](./01-deception-mechanics.md) · [Edge 指南](../edge-proxy.md) | **已交付于 v4.1.0**（v5.1.0 覆盖 LDAP/Memcached 锁外 Tarpit） | Core `TarpitDelayForDepth` + `ssh`/`redis`/`pg`/`mysql`/`ldap`/`memcached`/`smtpdecoy` 渐进延迟 + Edge Stage 3 专属 L3/L4 自适应 Tarpit（`0..5s`） | `server.limited` 无锁 `PoolMeter` Little's Law 二次凸压降调压器与深层分块慢滴 |
| **5** | **确定性多协议、LDAPv3、Memcached、MySQL v10、Docker/OCI 容器 API、TLS JA4、WebSocket & AI 网关融合诱捕** | [卷一 · 创新五](./01-deception-mechanics.md) · [数据/目录/缓存手册](../data-decoys.md) | **已交付于 v5.1.0** | **v5.1.0 新增纯 Go RFC 4511 LDAPv3 目录诱饵（`internal/ldapdecoy`, `ChannelLDAP=26`, `T1087.002`）与 Memcached ASCII 缓存诱饵（`internal/memcacheddecoy`, `ChannelMemcached=27`）**，与 MySQL v10/Docker & OCI C5/TLS JA4/WebSocket/`GET /mcp` SSE/REST/MCP/GraphQL/AI Gateway & RAG/Cloud IMDS & K8s/Git & S3/SSH/Redis/PG/SMTP/UDP DNS 构成全栈零依赖诱捕矩阵 | 扩展 gRPC reflection / AMQP / ClickHouse 只读协议诱饵面 |
| **6** | **有状态虚拟诊断与演练工作流推进（`DiagWorkflow`）** | [卷一 · 创新六](./01-deception-mechanics.md) · [多协议 MTD 指南](../polyglot-mtd.md#5-四态纯内存-diagworkflow-与有界-sse-日志流internalenginediaggo-internalsitediaggo) | **已交付于 v2.5.0** | `internal/engine/diag.go` + `internal/site/diag.go`：纯内存零 `os/exec` 4 态自动机与 4 帧确定性 SSE 日志流 | 扩展虚拟文件系统/只读行级 CoW Overlay（`vfs_file`/`db_row`） |
| **7** | **基于纪元的金丝雀漂移与动态目标前缀轮转（`EpochWindow` MTD）** | [卷一 · 创新七](./01-deception-mechanics.md) · [多协议 MTD 指南](../polyglot-mtd.md#3-epochwindow-动态目标前缀轮转internalsceneepochgo-internalengineepochgo) | **已交付于 v2.5.0**（v5.1.0 覆盖全 27 通道） | `internal/scene/epoch.go` + `internal/engine/epoch.go`：无锁 `atomic.Pointer[scene.EpochWindow]`（实测 `983.1 ns/op`），无缝覆盖 HTTP/Container API/WebSocket/AI 网关/Redis/PG/MySQL/LDAPv3/Memcached/UDP DNS/SMTP | 细化独立 `cached_epoch_replay` 规则与跨节点纪元主密钥同步 |
| **8** | **防御侧成本不对称遥测计量器（`CampaignMeter`）与原生 OpenMetrics 总线** | [卷一 · 创新八](./01-deception-mechanics.md) · [可观测性手册](../observability-and-deploy.md) | **已交付于 v5.1.0** | v5.1.0 扩展至 **57 Core 指标族（63 序列）+ 15 Edge 指标族（15 序列）= 72 族 / 78 序列**并接入 **Console UI v5.1 15 格态势条**（实测 `avg_est_adcr = 3,863.74×`） | 扩展可选 `runtime/metrics` Go 运行时 GC/内存低基数指标分组 |

### 2.2 卷二：Doctor 部署安全审计、24/7 韧性运维、原生 TLS 高可用边缘、五格式编译器与闭环治理（`02-edge-orchestration-and-bridge.md`，7 项）

| # | 创新名称 | 专著章节 | 当前状态 | Ouroboros v2.0–v5.1.0 已落地实现 | 后续演进深化方向 |
| :-: | :--- | :---: | :---: | :--- | :--- |
| **9** | **零依赖 `ouroboros-bridge` 策略与联邦拓扑编译器及 `ouroboros doctor` 7 项部署审计** | [卷二 §1](./02-edge-orchestration-and-bridge.md) · [Doctor 手册](../mysql-container-and-doctor.md) · [Bridge 指南](../bridge.md) | **已交付于 v5.0.0**（v5.1.0 升级 57 族） | `internal/bridge` + `cmd/ouroboros-bridge`（`v5.1.0`：6 规则 `TruthGate`、`-nodes` 零密钥拓扑、8 项 `preflight`）+ `internal/doctor` + `ouroboros doctor` 固定 7 项离线与实时回环部署安全审计（含纯数字回环防 SSRF、**57 族核验**、`421 StrictAuthority`） | 只读 `world.db` SQLite 桥接与远端 GitOps PR 自动化集成 |
| **10** | **纯 Go Edmonds-Karp 最小割咽喉点优化器（Min-Cut Optimizer）** | [卷二 §2](./02-edge-orchestration-and-bridge.md) | **核心已交付（v2.0）+ 后续深化** | `internal/bridge/mincut.go`：确定性流网络与纯 Go Edmonds-Karp BFS `SolveMinCut`（实测 `3.15 µs/op`） | 顶点分裂点咽喉建模、`pinned_non_cuttable` 业务生命线锁死与 Cilium/Tetragon 渲染 |
| **11** | **Fail-Open 原生 TLS、多诱饵高可用池、L3/L4 自适应 Tarpit 与零停机原子热重载网关（`cmd/ouroboros-edge`）** | [卷二 §3](./02-edge-orchestration-and-bridge.md) · [Edge 指南](../edge-proxy.md) | **已交付于 v4.2.0**（v5.1.0 统一发版） | `internal/edge` + `cmd/ouroboros-edge`（`v5.1.0`）：`-tls-listen` 原生 HTTPS 终结、16 节点一致性哈希池（`17.78 ns/op, 0 allocs`）+ 5s 冷却故障转移、L3/L4 自适应 Tarpit、原子热重载、300s 零分配熔断与 15 族 `/edge/metrics` | 扩展原生 Envoy `ext_proc` gRPC 协议与 eBPF/XDP 内核态快速丢弃协同 |
| **12** | **24/7 韧性 Sink、多节点联邦、12 项 ATT&CK 离线取证、Console UI v5.1 与 72 族 OpenMetrics 编排** | [卷二 §4](./02-edge-orchestration-and-bridge.md) · [可观测性手册](../observability-and-deploy.md) | **已交付于 v5.1.0** | 24/7 有界日志 `0600` 自动轮转 + Webhook 退避重试；多节点 HMAC 联邦网；离线取证支持 **12 项 ATT&CK（+`T1087.002`、`T1213` 增认 `memcached_decoy`）** + JA4 聚合；Console UI v5.1（**15 格条**）；OCSF `2004`（`v5.1.0`）；STIX 2.1（`"ldap-decoy"`, `"memcached-decoy"`, `"mysql-decoy"`, `"container-api-decoy"`, `x_ouroboros_ja4`, `"websocket-decoy"`）；OpenMetrics **72 族 / 78 序列**与 **26 条 Prometheus 告警** | 扩展 TAXII 2.1 服务端集合与联邦节点 mTLS 证书自动轮换 |
| **13** | **闭环治理优先级重排与规则 Auto-Retire 自动退场引擎** | [卷二 §5](./02-edge-orchestration-and-bridge.md) · [Bridge 指南](../bridge.md) | **已交付于 v3.1.0**（v5.1.0 联动全栈） | `internal/bridge/{feedback,governance,diff}.go`：`feedback` 在野提权 `P0_IMMEDIATE`；`compile -governance` 与 `diff -retire-out` 自动退役已修复规则 | 72h 指数时间衰减加权与工单系统双向状态同步 |
| **14** | **确定性防御 CI 回归仿真器（`ouroboros-sim`）CI/CD 基线回归闸门、24 Fuzz 与 18 包 54 项微基准** | [卷二 §6](./02-edge-orchestration-and-bridge.md) · [基准报告](../benchmarks.md) | **已交付于 v5.1.0** | `cmd/ouroboros-sim`（`v5.1.0`：全开 **17 项专项**含 `-ldap`/`-memcached`/`-mysql`/`-container`/`-tls`/`-ws`，`ops_per_sec = 4,955.40 req/s`、`avg_est_adcr = 3,863.74×`，内置 `-baseline-out`/`-compare` CI 回归闸门）；**28/28 有测 Go 包**；全仓 **24 个 `func Fuzz*`（跨 17 包）**与 **18 包 54 项微基准** | 扩展跨可用区大规模多节点联邦长稳压力测试模板 |
| **15** | **离线五格式场景编译器与语义 Diff（`cmd/ouroboros-forge`）** | [Forge 指南](../forge.md) | **已交付于 v4.1.0**（v5.1.0 统一发版） | `internal/forge` + `cmd/ouroboros-forge`（`v5.1.0`）：5 格式输入（OpenAPI 3.x / Swagger 2.0 / HAR 1.2 零密钥剥离 / 纯词法 Access Log / Routes）、`diff` 子命令（退出码 `0`/`1`/`2`）、2 个 Fuzz 与 4 项微基准 | 扩展 GraphQL SDL Schema 直接导入与增量场景合并 |

---

## 3. 阅读与实操路径推荐

| 读者角色 | 推荐阅读顺序 |
| :--- | :--- |
| **快速上手 v5.1.0 LDAPv3 目录诱饵、Memcached 缓存诱饵、MySQL v10、Docker/OCI 容器 API 与 `ouroboros doctor`** | [产品总览](../../README.md) → [数据面、目录/缓存与邮件凭据诱捕手册](../data-decoys.md) → [MySQL、容器 API 与 Doctor 自检手册](../mysql-container-and-doctor.md) → [量化性能基准报告](../benchmarks.md) |
| **审阅原生 TLS JA4、WebSocket、多节点联邦、高可用边缘与 12 项 ATT&CK 离线取证** | [TLS JA4、WebSocket 与 24/7 韧性手册](../tls-ja4-and-websocket.md) → [联邦裁决、AI 网关与离线取证手册](../federation-and-forensics.md) → [可观测性与生产部署手册](../observability-and-deploy.md) → [Fail-Open 边缘代理指南](../edge-proxy.md) → [Bridge 与 Sim 工程指南](../bridge.md) → [系统架构与包契约](../architecture.md) |
| **审阅 18 包 54 项实测基准、24 个 Fuzz 与 CI 回归门禁** | [量化性能基准报告](../benchmarks.md) → [主动防御评估体系](../evaluation.md) → [欺骗面与因果循环设计](../deception-design.md) → [安全边界与合规](../../SECURITY.md) |
