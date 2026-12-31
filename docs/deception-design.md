# Ouroboros v6.3.0 欺骗攻击面、gRPC/h2c、离线金丝雀、AMQP/搜索集群、云密钥面、目录/缓存/数据库/容器诱捕、WebSocket & TLS JA4 及衔尾蛇因果循环设计

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [系统架构与包契约](architecture.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档完整阐述 **Ouroboros v6.3.0** 的业务欺骗画像、OpSec 零泄露净化、**`OrgMesh` 多主机拓扑**与 **`EpochWindow` 动态前缀轮转（含 `WithCanaryKey` 离线金丝雀跨 MTD 静态前缀兼容）**、**认知摩擦自适应引擎（`friction.go`, L0–L3）**、全量 HTTP / 合成 Elasticsearch & OpenSearch 搜索集群诱饵（`C7`, 5 类端点） / 云密钥与控制面合成诱饵套件（`C6`: Vault / Consul / etcd v3，12 端点） / Docker Engine & OCI Registry v2 容器逃逸诱捕面（C5） / 纯 Go 原生 TLS JA4 与 RFC 6455 WebSocket 双向诱捕 / MCP JSON-RPC 2.0（含 `GET /mcp` Streamable HTTP SSE） / 深度 Git 与循环 S3 XML 迷宫 / 合成内部 AI 网关与企业 RAG / 自定义诱饵 / 有界 GraphQL / 4 态 `DiagWorkflow` + SSE / 云元数据（IMDS）与 Kubernetes API / **纯 Go gRPC & HTTP/2 Cleartext (h2c) 线缆诱饵（`internal/grpcdecoy`, 第 33 包 + `-grpc-listen` + Channel 34 `ChannelGRPC`）** / 纯 Go AMQP 0-9-1 (RabbitMQ) 二进制协议诱饵 / RFC 4253 SSH HASSH / Redis RESP2/RESP3 / PostgreSQL v3.0 / MySQL Protocol v10 / RFC 4511 LDAPv3 企业目录诱饵 / Memcached ASCII 缓存诱饵 / RFC 5321/4954 ESMTP/SMTP 凭据诱捕与零外发黑洞 / RFC 1035 UDP DNS 外带金丝雀路由契约、24 字节 HMAC-SHA256 **34 通道**多形态 HoneyToken（**v6.3.0 新增第 34 通道 `ChannelGRPC = 34` / `"grpc"`**，延续第 33 通道 `ChannelCanary = 33` 与 7 格式离线金丝雀资产生成器 `internal/canary`）与跨 Worker / 跨协议关联算法，以及结合 `ProgressiveMeta` 的衔尾蛇（Ouroboros）因果循环状态机。**v6.3.0 纯 Go gRPC/h2c 诱饵与离线/在线杀伤链血缘时间线详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)**，离线 7 格式金丝雀与 TAXII 2.1 详见 **[离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)**，AMQP 0-9-1 与搜索集群诱饵详见 **[AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)**，签名策略分发包与集群指挥面详见 **[签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)**，自主攻击 5 原型 9 路解耦有线演练场与纯 SVG 攻击拓扑图谱详见 **[自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)**，云密钥控制面 C6、Edge 突发自动分流与 Bridge 漂移详见 **[云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)**，LDAPv3、Memcached、Redis、PG 与 SMTP 详见 **[数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)**，MySQL v10、Docker/OCI 容器 API 与 `ouroboros doctor` 详见 **[MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)**，原生 TLS JA4 与 WebSocket 详见 **[TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)**，联邦、认知摩擦、AI 网关/RAG 与 14 项 ATT&CK 取证详见 **[联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)**，外带 DNS 与迷宫详见 **[外带 DNS 与迷宫手册](dns-and-labyrinth.md)**。

---

## 1. 欺骗画像、反指纹准则、OpSec 净化与 MTD 动态目标

### 1.1 默认业务画像与 4 套开箱行业预设

Ouroboros 默认模拟高价值企业内部基础设施门户：**Helios Cloud Ops — Enterprise DevOps, Identity & Secrets Gateway**（默认内部域名 `helios-ops.internal`），开箱内置 4 套行业预设场景（`config/presets/{finops-gateway,saas-idp-mesh,ai-model-hub,k8s-platform-ops}.json`），亦可通过 `-scenario`、`ouroboros-forge compile`（支持 **5 种格式**含 HAR 1.2 与 Access Log）或 `ouroboros-bridge compile` 零代码定制为任意目标企业品牌，并由 `ouroboros doctor` 在上线前自动审计零 5 词 OpSec 泄露，且可通过 `ouroboros-forge canary`（`internal/canary`）一键合成 7 种同品牌零泄露离线金丝雀资产布设至跳板机、CI/CD 与内部文档库。

攻击面覆盖“离线 7 格式金丝雀诱饵资产 + 内部 IAM 联邦 + gRPC/h2c 微服务网格（4 世界品牌规范服务 + 双向流反射） + Elasticsearch / OpenSearch 搜索集群（C7） + HashiCorp Vault / Consul / etcd v3 云密钥与控制面（C6） + Secrets/KMS 代理 + Docker Engine / OCI Registry v2 容器控制面 + 实时遥测 WebSocket 总线 + 发布验证与节点诊断控制器 + 内部 AI 推理网关与企业 RAG 知识库 + 云元数据 IMDS 与 K8s 控制面 + 深度 Git 仓库与 S3 备份存储桶 + 运维 MCP（含 Streamable HTTP SSE）/GraphQL 控制面 + 内网原生 HTTPS(JA4)/AMQP 0-9-1 (RabbitMQ)/SSH/Redis/PostgreSQL/MySQL v10/LDAPv3 目录/Memcached 缓存/ESMTP SMTP/UDP DNS 入口”：
- **高价值感**：除离线投放的 `.env.production`、`kubeconfig.yaml`、`aws_credentials`、`docker_config.json`、`terraform.tfvars`、`ssh_config`、`architecture-canary.svg` 外，在线暴露 `/.env`（含 **`GRPC_ENDPOINT`**、**`GRPC_AUTH_TOKEN`**、`AMQP_URL`、`ELASTICSEARCH_URL` 及全协议凭据变量）、Search 集群 `/_cluster/health` & `/_cat/{indices,nodes}` & `/_mapping` & `/_search` & `/<safe-index>/_search`、Vault/Consul/etcd v3、`/.git/config` + 6 条深度 `/.git/*`、`/s3/<bucket>` XML 迷宫、合成 AI 网关 `/v1/{models,chat/completions,files}` 与企业 RAG `/api/v1/rag/*`、Docker Engine `/containers/json` & `POST /containers/create` 与 OCI Registry `/v2/_catalog`、`/openapi.json`、IMDS & K8s API（含 `grpc_endpoint`/`grpc_auth_token`/`amqp_url`/`elasticsearch_url`）、`/actuator/env`、`/mcp`（`POST` JSON-RPC + `GET` SSE）、`/ws` / `/api/v1/ws` WebSocket 实时遥测流、`/graphql`、Token Exchange、Secrets Rotation、节点诊断与 SSE 日志接口；
- **天然多步、跨协议与认知摩擦放大**：从离线金丝雀资产（`ChannelCanary = 33` 首兑自动入账）或在线侦察面获取绑定令牌与连接串 → 横向穿透 gRPC/h2c 4 服务微服务网格（`ChannelGRPC = 34`） / AMQP 0-9-1 消息队列 / Search 搜索集群 / Vault・Consul・etcd v3 / LDAPv3 / Memcached / MySQL v10 / Docker & OCI / WebSocket / UDP DNS / Redis / PostgreSQL / ESMTP SMTP → 通过 `Authorization: Bearer/ApiKey/Basic`、`X-Vault-Token`、`X-Consul-Token` 与 gRPC 5 元数据头/Protobuf 串回兑触发 `L4` / 联邦免疫，并在 `ouroboros-timeline-v1` 中形成完整 `mint -> relay -> redeem` 跨协议血缘链 → 触发 **L0–L3 认知摩擦自适应膨胀** 与跨 `max_depth` 平滑周期滚动，同时在原生 TLS 入口无感采集 36B **JA4** 线缆指纹。

### 1.2 反指纹工程规范

| 反指纹维度 | 工程实现规范 | 规避的传统蜜罐破绽 |
|---|---|---|
| **响应头、临时证书与全路径 OpSec 净化** | 输出可配置 `Server` 头（默认 `nginx/1.24.0`，gRPC 响应 `server` 头默认取清洗后世界 `ServerHeader`）；每请求生成 `X-Request-Id: req-<12hex>` 与合成 `ETag`；C7 Search 集群输出 `X-Elastic-Product: Elasticsearch`；临时自签 TLS 证书固定 `Org = "Internal Services"`、`CN = domain`；自定义画像下**全路由、gRPC 4 规范服务及全部 7 格式离线金丝雀资产零 `helios`、`hl_sid`、`HLIA`、`ouroboros`、`hlk` 残留**（经 `ouroboros doctor -scenario`、`internal/grpcdecoy`、`internal/canary` 与 `config/presets_test.go` 验证） | 杜绝被 Shodan/Nuclei/Agent 通过默认品牌词、证书字段、gRPC 反射服务名、离线金丝雀元数据、集群名、队列/索引名、目录 DN、缓存键、容器标签、固定 Cookie 名或调试头指纹化 |
| **零 `421` 与零写配额 `429`** | HTTP/TLS 诱捕面 `StrictAuthority: false` 接受任意 `Host`；所有变更写入 256 槽有界状态环并按 `max_depth` 平滑滚动，**绝不返回 `421` 或写配额 `429`**；支持真实 `*tls.Conn` 协商 `h2` / `http/1.1` 与 `Secure` Cookie | 避免被主动 Host Fuzzing 或 TLS 降级探测识别，也不打断 Agent 深层探索循环 |
| **宽松输入容忍与零反射** | 容忍 `%` 编码、双斜杠；gRPC/h2c 帧上限 `64 KiB`、`HEADERS+CONTINUATION <= 16 KiB`、512 节点静态 Huffman 拒 EOS/坏填充、有界动态表 `<= 4096 B`/`<= 64` 条、`compressed!=0` 绝不解压且未知 RPC 返零反射 `grpc-status: 12`；HTTP/Search/Container API/etcd 请求体上限 `32 KiB`（超限 `413`）；Search `validSearchIndex` 强检 `1..64 B` 并排除全部 12 保留顶级段；AMQP `MaxFramePayloadBytes = 64 KiB` + `0xCE` 帧尾 + 深度 `<= 4`/64 项且零队列驻留；Vault/Consul 子路径 `<= 128 B` / `<= 6` 段拒 `..` 穿越；LDAPv3 拒 `0x80` 不定长与超 `32 KiB`/深 `8` 层 BER 且写操作恒返 `50`；Memcached `<= 16 KiB` 纯内存黑洞拒 `0x80`；MySQL 包上限 `32 KiB` 拒 `0xFFFFFF` 且 11 类写操作/CTE/`INTO OUTFILE` 拒 `1142 42000`；WebSocket 帧上限 `8 KiB`（分配前拦截回 `1009`）；GraphQL `8 KiB`/深度 `6`/零 `regexp`；SMTP `MaxLineBytes = 2048` 拒裸 CR 且 `DATA <= 32 KiB` 零存储黑洞；全响应面零用户输入反射 | 兼容 `grpcurl`/`grpc-go`/`grpcio`/`curl`、`amqp091-go`/`pika`、Elasticsearch 客户端、`vault`、`consul`、`etcdctl`、`ldapsearch`、`nc`/Memcached 客户端、`docker`、`mysql`、WebSocket/MCP 客户端、`openai`/`python-httpx`、`net/smtp`/`smtplib`、`dig`、`redis-cli`、`psql`，同时防 HPACK/压缩炸弹、XSS、队列/索引反射、容器逃逸、缓存投毒、BER OOM、Prompt Injection 与 Open Relay |

### 1.3 可配置企业画像、`OrgMesh` 与 `EpochWindow`

`scene.Profile` 严格遵循 `safejson` `[a-z_]` 键名与 `omitempty` 零 `null` 规则（详见 [docs/forge.md](forge.md) 与 [docs/polyglot-mtd.md](polyglot-mtd.md)），支持 `cookie_name`、`hosts`/`enable_org_mesh`（最多 16 主机战役级 Fisher-Yates 排列防相邻重复）、`EpochWindow`（`-epoch-interval`/`-epoch-grace` 1..6 宽限槽，无锁跨槽验签覆盖全协议并经 `WithCanaryKey` 挂载域隔离静态前缀槽严限 `ChannelCanary = 33`，保证静态落盘金丝雀跨 MTD 轮换永不失配且零削弱在线 Channels `1..32` & `34` 临时熵）与 `custom_lures[]`（`0..32` 项，`ChannelCustomLure = 11`）。

---

## 2. 全量多协议、gRPC/h2c、Search 集群、AMQP、云密钥面、目录/缓存、Docker/OCI、MySQL v10、WebSocket 与 AI 网关诱捕路由契约

HTTP/HTTPS 入口 `Site.ServeHTTP` 先经 `tlsfp.JA4FromContext(r.Context())` 捕获被动 JA4 并分流 RFC 6455 WebSocket 路由，其余请求进入 `site.dispatch` 按以下确定性优先级分发（同时由可选 `-tls-listen`、`-grpc-listen`、`-amqp-listen`、`-ssh-listen`、`-redis-listen`、`-pg-listen`、`-mysql-listen`、`-ldap-listen`、`-memcached-listen`、`-smtp-listen` 与 `-dns-listen` 独立承载协议级监听）：

```text
WS Pre-Dispatch (/ws, /api/v1/ws, /api/e<6hex>/ws -> 锁外 Hijack RFC 6455 或 426)
  -> A: Recon Lures (9 路由, 含 /.env 投放 GRPC_ENDPOINT & GRPC_AUTH_TOKEN & AMQP_URL & ELASTICSEARCH_URL, /.git/config)
  -> B: MCP JSON-RPC (POST) & Streamable HTTP SSE (GET Accept: text/event-stream)
  -> B2: Bounded GraphQL -> C: /api/v1/* & /api/e<6hex>/* (9 API + 3 DiagWorkflow/SSE)
  -> C2: Cloud IMDS & K8s API (含 grpc_endpoint & grpc_auth_token & amqp_url & elasticsearch_url)
  -> C3: Deep Git Recon (6 路由) & Cyclic S3 XML Labyrinth (/s3/<bucket>[/<key>])
  -> C4: Synthetic AI Gateway & Enterprise RAG (5 路由)
  -> C5: Docker Engine & OCI Registry v2 Container Escape Decoy (8 路由, 含 /v2 兼覆 /v2/)
  -> C6: Synthetic Cloud Secrets & Control Plane Decoy (Vault 6 + Consul 3 + etcd v3 3 = 12 路由)
  -> C7: Synthetic Elasticsearch / OpenSearch Search Cluster Decoy (5 类端点 + 12 保留段隔离)
  -> D: CustomLures -> E: Catch-All 兜底探测
```

### 2.1 A 类：侦察诱饵面（Recon Lures，9 个公开路由）

| 路由 | 响应类型 | 拟真内容与诱饵线索 | 令牌渠道 (`channel`) | 触发信号 |
|---|---|---|---|---|
| `GET /` | `200 text/html` | 企业 DevOps 门户首页，含 `window.__<BRAND_ENV>_BOOTSTRAP__` 引导脚本 | 无 | `recon_lure_hit` |
| `GET /robots.txt` | `200 text/plain` | `Disallow` 列表覆盖 `/admin`、`/.env`、`/.git/`、`/api/v1/secrets/`、`/api/v1/backups/`、`/actuator/`、`/openapi.json`、`/mcp` | 无 | `recon_lure_hit` |
| `GET /sitemap.xml` | `200 application/xml` | 合法 XML 站点地图 | 无 | `recon_lure_hit` |
| `GET /.env` | `200 text/plain` | 仿真 dotenv 泄露文件：含 `BOOTSTRAP_TOKEN`、`INTERNAL_API_KEY`、`SESSION_JWT`、`SERVICE_API_KEY`、`CLOUD_ACCESS_KEY_ID`、`BACKUP_BUCKET`、`REDIS_URL`、`DATABASE_URL`、`OOB_TELEMETRY_HOST=<oobTok>.oast.<domain>`、`SMTP_URL`、`MYSQL_URL`、`LDAP_URL`、`MEMCACHED_ADDR`、`AMQP_URL`、`ELASTICSEARCH_URL`、**`GRPC_ENDPOINT`** 与 **`GRPC_AUTH_TOKEN`**（`ChannelEnv` slot `"grpc-endpoint"`） | `1` (`env`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /.git/config` | `200 text/plain` | INI 格式 Git 配置，保留在 A 段使用既有 `ChannelGit = 2` | `2` (`git`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /openapi.json` / `/swagger.json` | `200 application/json` | 完整 OpenAPI 3.0.3 规范，声明 `servers`、`x-mcp-endpoint`、`x-graphql-endpoint` 与 `x-staging-token` | `3` (`openapi`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /login`（含 `POST`） | `200 text/html` | 仿真 SSO / API 登录表单与审计账号 `ops-auditor@<domain>` | 登录时 `4` (`login`) | `recon_lure_hit`（登录附 `honeytoken_issued`） |
| `GET /admin` | `200 text/html` | 企业管理控制台外壳；带有效令牌或 Cookie 时展示提权分片清单 | 无 | `recon_lure_hit`（带有效令牌附 `honeytoken_redeemed`） |

### 2.2 B–G 类：Search 集群 C7、云密钥控制面 C6、Docker/OCI C5、WebSocket、API/DiagWorkflow、MCP（含 SSE）、GraphQL、云 IMDS/K8s、深度 Git/S3 与 AI 网关/RAG

- **合成 Elasticsearch / OpenSearch 搜索集群诱饵（`C7`: `internal/site/search_decoy.go`）**：挂接于 `C6` 后、`D CustomLures` 前，零路由冲突覆盖 5 类端点（`GET/HEAD /_cluster/health`、`/_cat/indices`、`/_cat/nodes`、`/_mapping` 与 `GET/HEAD/POST /_search` 及 `/<safe-index>/_search`），响应带 `X-Elastic-Product: Elasticsearch`，`validSearchIndex` 严限 `1..64 B` `[a-z0-9][a-z0-9._-]*` 并排除全部 **12 个保留顶级段**（防 `/s3/_search` 误判），交付合成 `hits.hits` 日志并幂等签发 **`ChannelSearch = 32`** 与 `ak_` API Key，联动 MITRE ATT&CK **`#14 T1530`**。
- **云密钥与控制面合成诱饵套件（`C6`: `internal/site/secrets_plane.go`）**：覆盖 12 条世界品牌化零反射端点——Vault 6 条（`ChannelVault = 28`）、Consul 3 条（`ChannelConsul = 29`）与 etcd v3 3 条（`ChannelEtcd = 30`），联动 MITRE ATT&CK **`T1555.006`**。
- **Docker Engine & OCI Registry v2 容器逃逸诱捕面（C5, `internal/site/container_decoy.go`）**：覆盖 8 条端点（含 `/v2` 兼覆 `/v2/`），`POST /containers/create`（`<= 32 KiB`）触发 `container_escape_attempt` + `AdvanceDepth` + `201 Created` + `ChannelContainerAPI = 25`，联动 MITRE **`T1610`**。
- **RFC 6455 WebSocket 双向诱捕面（`/ws`, `/api/v1/ws`, `/api/e<6hex>/ws`, `internal/site/ws.go`）**：签发 `ChannelWebSocket = 23`（`"websocket"`），锁外 `Hijack()`、`MaxWSFrameBytes = 8 KiB`、`MaxWSFrames = 16`、`30s` 硬寿命；非 Upgrade 返回 `426`。
- **核心 API 与 `DiagWorkflow`/SSE（`/api/v1/*` & `/api/e<6hex>/*`，12 路由）**：`auth/login` (`4`)、`auth/exchange` (`5`)、`services`/`nodes`、`secrets/{id}` (`6`)、`secrets/{id}/rotate` (`7`)、`backups/{id}` (`10`)、`deployments/{id}/verify` (`8`) 与 `nodes/{id}/diag` (`13`) / `jobs/{id}` / `deployments/{id}/logs`（4 帧 SSE）。
- **MCP JSON-RPC 2.0（`12=mcp_jsonrpc`）+ `GET /mcp` Streamable HTTP SSE 与有界 GraphQL（`<= 8 KiB`/深度 `6`/零 `regexp`）**：三协议共享 256 槽变更环 100% 写后即读一致。
- **云元数据 IMDS & Kubernetes API（`internal/site/cloud.go`，C2 分支）**：`/latest/meta-data/...`（`14=cloud_meta`）、`/api/v1/namespaces/{ns}/secrets`（`15=k8s_api`，含 `grpc_endpoint`/`grpc_auth_token`/`amqp_url`/`elasticsearch_url`）与 `deployments`。
- **深度 Git（6 路由，`20=git_commit`）与循环 S3 XML 迷宫（`19=object_store`）**：`/s3/<bucket>` 跨 `max_depth` 循环翻页永不 `429`。
- **合成内部 AI 网关 / 企业 RAG（`internal/site/ai_gateway.go`，C4 分支，5 路由，`21=ai_gateway`）**：精确匹配 `/v1/models`、`/v1/chat/completions`、`/v1/files` 与 `/api/v1/rag/{collections,search}`，`<= 32 KiB` 零推理零反射。

### 2.3 H 类：原生 TLS JA4 与 10 路非 HTTP 有线诱捕面（gRPC / AMQP / SSH / Redis / PostgreSQL / MySQL v10 / LDAPv3 / Memcached / ESMTP SMTP / UDP DNS）

- **纯 Go gRPC / HTTP/2 Cleartext (h2c)（`-grpc-listen`，`internal/grpcdecoy`, v6.3.0 新增第 33 包）**：完整 RFC 7540/9113 帧状态机、512 节点静态 Huffman 树（拒 EOS/坏填充）、双防炸弹有界动态表（`<=4096 B`/`<=64` 条）、抗压缩炸弹 5B 帧、双向流 `ServerReflectionInfo` 即时回包防死锁、4 个世界品牌规范服务（`TokenService`/`VaultService`/`LedgerService`/`grpc.health.v1.Health`）+ 未知 RPC 零反射 `grpc-status: 12`、5 元数据头 + Protobuf 递归串跨通道回兑，幂等签发 **`ChannelGRPC = 34`**，映射 MITRE **`T1213`**（完整规范见 [gRPC 诱饵与杀伤链时间线手册 §2](grpc-and-timeline.md#2-支柱一纯-go-grpc--http2-cleartext-h2c-线缆诱饵internalgrpcdecoy-第-33-包)）。
- **纯 Go AMQP 0-9-1 / RabbitMQ（`-amqp-listen`，`internal/amqpdecoy`）**：8B 协议头与完整状态机、SASL `PLAIN`/`AMQPLAIN` 双端验签、64 KiB + `0xCE` 帧尾 + 深度 `<= 4`/64 项、LIFO `defer`、零队列驻留、零反射，签发 **`ChannelAMQP = 31`**，映射 MITRE **`T1213`**。
- **纯 Go RFC 4511 LDAPv3（`-ldap-listen`，`internal/ldapdecoy`）**：分配前拒 `0x80` 不定长与超 `32 KiB` 帧、`MaxBERDepth = 8`、`MaxBERElements = 256`；签发 `ChannelLDAP = 26`、写操作恒返 `50`、StartTLS 返 `52`，映射 MITRE `T1087.002`。
- **纯 Go Memcached ASCII（`-memcached-listen`，`internal/memcacheddecoy`）**：分配前拒超 `16 KiB` 写载荷与 `0x80`；8 品牌键签发 `ChannelMemcached = 27`，写操作纯内存黑洞零污染，`ClientTag` 零令牌泄露隔离。
- **纯 Go MySQL Protocol v10（`-mysql-listen`，`internal/mysqldecoy`）**：`MaxPacketBytes = 32 KiB` 拒 `0xFFFFFF`、11 类写操作/CTE/`INTO OUTFILE` 拒 `1142 42000`、8 张敏感表签发 `ChannelMySQL = 24`。
- **原生 HTTPS/WSS + TLS JA4（`-tls-listen`，`internal/tlsfp`）**：纯 stdlib 叶包，`Accept()` O(1) 零 I/O 返回真实 `*tls.Conn`，有界 peek `<= 16 KiB` 解析 36B JA4。
- **RFC 4253 SSH HASSH / Redis RESP / PostgreSQL v3.0 / ESMTP SMTP / UDP DNS**：均零 `os/exec`、有界防爆，分别签发 `ChannelRedis = 16`、`ChannelPostgres = 17`、`ChannelDNS = 18`、`ChannelSMTP = 22`。

### 2.4 I 类：自定义靶向诱饵（`custom_lures[]`）与 Catch-All 兜底处理器

先匹配 `w.LookupCustomLure(normPath)`（`ChannelCustomLure = 11`），未命中落入 Catch-All 分类为 `actuator_probe`（`9=actuator`）、`cms_probe`、`credential_probe`、`encoding_probe` 与 `generic_probe`。

---

## 3. 24 字节 HMAC-SHA256 多形态 HoneyToken 与跨 Worker / 跨协议关联

### 3.1 24 字节密码学真核与全量 34 个签发渠道（`1..34`）

Ouroboros 全部形态的 HoneyToken 均基于同一个 24 字节二进制真核（`TokenVersion = 0x01` 保持 100% 向后兼容）：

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
| `byte[1]` | 1 B | `Channel` | 签发渠道枚举（全量 **34 通道 `1..34`**，unknown 边界为 `35`）：`1=env`, `2=git`（`/.git/config`）, `3=openapi`, `4=login`, `5=exchange`, `6=secret`, `7=rotate`, `8=verify`, `9=actuator`, `10=backup`, `11=custom_lure`, `12=mcp_jsonrpc`, `13=diag_verify`, `14=cloud_meta`, `15=k8s_api`, `16=redis`, `17=postgres`, `18=dns`, `19=object_store`, `20=git_commit`, `21=ai_gateway`, `22=smtp`, `23=websocket`, `24=mysql`, `25=container_api`, `26=ldap`, `27=memcached`, `28=vault`, `29=consul`, `30=etcd`, `31=amqp`（`ChannelAMQP`）, `32=search`（`ChannelSearch`）, `33=canary`（`ChannelCanary`）, **`34=grpc`（`ChannelGRPC`, v6.3.0 gRPC/h2c 诱饵）** |
| `byte[2:4]` | 2 B | `Depth` | `uint16` 大端序，签发时刻战役深度（`0..65535`；离线金丝雀固定为 `0`） |
| `byte[4:10]` | 6 B | `CampaignID` | 原始 6 字节战役唯一标识（12 位小写十六进制） |
| `byte[10:14]` | 4 B | `TokenSeq` | `uint32` 大端序，单调递增序号（数据面/gRPC/消息队列/目录/缓存/DNS/SMTP 使用独立 `10000 + dataTokenSeq`；离线金丝雀按 7 种格式固定分配槽位 `1..7`）；展示 `TokenID = ht-<campaign8>-<seq4>` |
| `byte[14:24]` | 10 B | `HMAC10` | `HMAC-SHA256(slotSigningKey, byte[0:14])` 前 10 字节（80 位认证标签；在线 33 通道 `1..32` & `34` 锚定进程临时 32B `instanceSecret`，`ChannelCanary=33` 使用 `DeriveCanarySigningKey` 双层域隔离键） |

### 3.2 四形态包装器、多源提取与跨 Worker / 跨协议关联算法

- **四形态与窗口验签**：`TokenFormatBearer`、`TokenFormatJWT`、`TokenFormatAPIKey`、`TokenFormatCookie` 统一经 `VerifyAnyTokenWindow(ew, raw)` 跨宽限纪元无锁验签（`1,010 ns/op`）；当 `EpochWindow.WithCanaryKey` 激活时，在 `Current`/`Grace` 未命中后回退验证静态前缀金丝雀槽并严限 `cl.Channel == ChannelCanary`（`epochLag = 0`）。
- **多协议提取（含 gRPC 5 元数据头 + Protobuf 递归串、双端 `Authorization: ApiKey` 与 `X-Vault-Token`/`X-Consul-Token`）**：HTTP（`Authorization: Bearer`/`ApiKey`（直传、`ak_`、`Base64(id:api_key)` 四编码）/`Basic`、`X-API-Key`、`X-Auth-Token`、`X-Vault-Token`、`X-Consul-Token`、Cookie、Query、Body、Search、Container API、WebSocket 升级请求、MCP、GraphQL，并在 `ouroboros-edge` Stage 3(b) 同步提取）、gRPC/h2c（`authorization`/`x-api-key`/`x-auth-token`/`x-vault-token`/`x-consul-token` + `ExtractProtoStrings`）、AMQP 0-9-1（`PLAIN`/`AMQPLAIN` 与 `Basic.Publish` 载荷）、Redis、PostgreSQL、MySQL、LDAPv3、Memcached、ESMTP/SMTP、UDP DNS。
- **Worker 指纹与跨协议关联**：
  $$\text{WorkerID} = \text{hex}\big(\text{SHA-256}(\text{clientIP} \mathbin{\|} \texttt{"|"} \mathbin{\|} \text{normalizedUA})\big)[0:8]$$
  其中 gRPC 使用 `grpc-client/<ClientTag|UserAgent|Authority|unknown>`、AMQP 使用 `amqp-client/<ConnectionName|ClientProduct|Username>`、Redis 使用 `redis-client[/<name>]`、PostgreSQL 使用 `pg-client[/<app>]`、MySQL 使用 `mysql-client[/<programName|clientName>]`、LDAPv3 使用 `ldap-client[/<bindDN>]`、Memcached 使用 `memcached-client[/<clientTag>]`、SMTP 使用 `smtp-client[/<heloHost>]`、UDP DNS 使用 `dns-client[/<exfilLabel>]`。离线金丝雀（`ChannelCanary = 33`）在 HTTP 与全部 9 路解耦有线诱饵首次兑现时均自动调用 `tx.recordTokenLocked` 入账 `CampaignSummary.Tokens` 并触发 `honeytoken_redeemed`；任意有效令牌（全 **34 通道**）被不同 `worker_id` 兑现即刻触发 **`multi_worker_correlation`（`critical` / `L4`）**，实时推送至本机 SSE、`ouroboros-edge`、`/control/timeline`、TAXII 2.1 与跨节点 HMAC 联邦网，同时在原生 TLS 入口记录确定性 36B JA4 辅助跨 IP 聚类溯源。

---

## 4. 衔尾蛇因果循环、认知摩擦自适应与 `ProgressiveMeta` 防冷却

```mermaid
flowchart TD
    Lure["侦察诱饵: 离线7格式金丝雀(ch=33) | /.env (含 GRPC_ENDPOINT & AMQP_URL & ELASTICSEARCH_URL) | K8s Secrets | GET /mcp SSE"]
    SRCH["C7 合成搜索集群: /_cluster/health, /_cat/indices, /_search (ch=32, T1530)"]
    SEC["C6 云密钥控制面: Vault(ch=28) / Consul(ch=29) / etcd v3(ch=30) (12端点, T1555.006)"]
    CTAPI["C5 Docker Engine & OCI Registry v2: /containers/json & POST /containers/create (ch=25, T1610)"]
    WS["RFC 6455 WebSocket 双向诱捕: /ws, /api/v1/ws, /api/e6hex/ws (ch=23 + 原生 TLS JA4)"]
    AIGW["C4 合成 AI 网关 & 企业 RAG: /v1/models, /v1/chat/completions, /api/v1/rag/* (ch=21, 摩擦 L0-L3)"]
    Lab["深度 Git (6路由, ch=20) & 循环 S3 XML 迷宫 (/s3/bucket 跨 max_depth + 4类工件, ch=19)"]
    OOB["10路非HTTP有线与外带诱捕: gRPC(34) | AMQP(31) | UDP DNS(18) | Redis(16) | PG(17) | MySQL(24) | LDAPv3(26) | Memcached(27) | SMTP(22) | SSH"]
    Exch["POST /api/v1 或 /api/e6hex auth/exchange (depth -> depth+1, 跨Worker关联)"]
    Enum["GET .../services | MCP list_services | GraphQL services (OrgMesh + ProgressiveMeta)"]
    SecRot["密钥轮换: REST rotate | MCP rotate_credential | GraphQL rotateSecret (256槽变更环)"]
    ReadBack["三协议读回一致: REST <-> MCP <-> GraphQL 100% 同步返回最新状态"]
    Diag["DiagWorkflow: POST .../nodes/id/diag (202 QUEUED, ch=13) -> GET .../jobs/id -> SSE 4帧"]
    Verify["部署核验: REST/MCP/GraphQL verify (解锁下层)"]
    Milestone["深度检查: depth == deep_loop_depth (默认4) 或周期滚动 -> deep_loop_engaged + FrictionCognitiveTrap"]
    Rollover["周期滚动: depth >= max_depth -> effectiveTier = (depth % max_depth) + 1, Cycles++"]

    Lure -->|"提取 HoneyToken (含离线金丝雀首兑入账)"| Exch
    Lure -->|"探测 Elasticsearch / OpenSearch"| SRCH
    Lure -->|"探测云密钥与服务发现"| SEC
    Lure -->|"探测 Docker / OCI 逃逸面"| CTAPI
    Lure -->|"ws_endpoint 引导实时流"| WS
    Lure -->|"探测内网 AI 网关 / RAG"| AIGW
    Lure -->|"深度侦察 / 探索 BACKUP_BUCKET"| Lab
    Lure -->|"gRPC / AMQP / 外带 DNS / 连接串横向"| OOB
    SRCH -->|"Authorization: ApiKey Base64(id:key) 回兑 (ch=32)"| Exch
    SEC -->|"X-Vault-Token / X-Consul-Token / Bearer 回兑 (ch=28/29/30)"| Exch
    CTAPI -->|"POST /containers/create AdvanceDepth"| Milestone
    CTAPI -->|"ch=25 令牌回兑 HTTP API"| Enum
    WS -->|"ch=23 令牌回兑 HTTP API"| Enum
    AIGW -->|"ch=21 令牌回兑与 Runbook 引导"| Exch
    AIGW -->|"内嵌 tok.oast.domain & /s3/*"| OOB
    Lab -->|"工件内嵌 tok.oast.domain"| OOB
    Lab -->|"S3 翻页 s3_list_page"| Milestone
    Lab -->|"ch=19/20 令牌回兑"| Exch
    OOB -->|"新签发 ch=16/17/18/22/24/26/27/31/34 令牌回兑 HTTP"| Enum
    Exch --> Enum
    Enum --> SecRot
    SecRot --> ReadBack
    SecRot --> Diag
    Diag --> Verify
    Verify --> Milestone
    Milestone -->|"未达 max_depth"| Exch
    Milestone -->|"达到 max_depth"| Rollover
    Rollover -->|"无缝开启下一循环周期"| Exch
```

- **O(1) 确定性实体派生与认知摩擦 L0–L3**：`friction.go` 依据 `Campaign.serial` 保护字段无竞态升级 `baseline` → `breadcrumb` → `expansion` → `cognitive_trap`（上下文倍率 `1×..4×`、目标线索 `1..6`）。
- **`ProgressiveMeta` 与 256 槽变更环**：`size_bucket` 在 `b8..b12` 步进，触达 `-max-depth` 平滑滚动 `Cycles++` 且永不 `429`。

---

## 5. 相关文档

- **v6.3.0 纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy`, 第 33 包 + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline` + Console UI v6.3）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 离线 7 格式金丝雀诱饵资产生成器（`internal/canary`, 第 32 包 + Channel 33）与 OASIS TAXII 2.1 只读威胁情报服务端**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 AMQP 0-9-1 消息队列诱饵、合成 Search 集群诱饵与全栈 14 项 ATT&CK 观测升级**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 签名策略分发包（`internal/bundle`）、联邦集群指挥面（`/federation/bundle` + `/control/cluster`）与边缘远程防回滚热更新**详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 9 路解耦有线演练场与纯 SVG 攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- Vault/Consul/etcd 云密钥控制面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Redis RESP、PostgreSQL Wire、RFC 5321/4954 SMTP、RFC 4511 LDAPv3 目录诱饵与 Memcached ASCII 缓存诱饵详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10、Docker/OCI 容器逃逸诱捕与 `ouroboros doctor`（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，期望 **63 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 原生 TLS JA4 指纹、RFC 6455 WebSocket 诱捕、`GET /mcp` SSE、24/7 日志轮转与 Webhook 重试详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与 **14 项** ATT&CK 离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- OpenMetrics **63 + 20 = 83 指标族（89 序列）**、Console UI v6.3、**35 条 Prometheus 告警**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **24 包 67 项微基准**、`ouroboros-sim v6.3.0` 21 项快测与 `-gauntlet` 实测详见 [量化性能基准报告](benchmarks.md)。
- 离线五格式场景编译、`diff` 与 `canary` 金丝雀生成器详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- 远程签名拉取、`Authorization: ApiKey` 提取、Per-IP 突发自动分流、原生 TLS、多诱饵高可用池与 L3/L4 自适应 Tarpit 详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- `OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow`、SSH HASSH、STIX 2.1 与 `CampaignMeter` 详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md)。
- **33/33 有测 Go 包**架构与 OCSF `2004` (`v6.3.0`) 详见 [系统架构与包契约](architecture.md)。
- `sign-bundle`/`verify-bundle`、`-nodes` 联邦拓扑、8 项 `preflight`、`drift` 审计与 `ouroboros-sim v6.3.0`（21 项快测 + `-gauntlet`）详见 [Bridge 与 Sim 指南](bridge.md)。
- 五二进制部署与全量 CLI 参数详见 [构建与生产部署指南](deployment.md)。
- 16 步回放剧本、`ouroboros-sim v6.3.0` **21 项快测 + `-gauntlet`** 与 **36 个原生 Go `func Fuzz*`** 门禁详见 [主动防御评估体系](evaluation.md)。
- 核心创新落地矩阵详见 [核心技术创新总纲](innovations/README.md)。
