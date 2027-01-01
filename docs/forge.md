# Ouroboros v8.1.0 离线五格式场景编译器、语义 Diff 与金丝雀生成器指南（`ouroboros-forge`）

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [Bridge 与 Sim 指南](bridge.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档为 **Ouroboros v8.1.0** 离线 API 规格与流量日志场景编译器及多格式金丝雀生成器 **`ouroboros-forge`**（`internal/forge` + `internal/canary` + `cmd/ouroboros-forge`，统一版本 **`v8.1.0`**）提供完整的技术规范与操作手册。`ouroboros-forge` 支持 **5 种离线输入格式**——**OpenAPI 3.x JSON**、**Swagger 2.0 JSON**、**HAR 1.2 浏览器/代理抓包（零密钥剥离）**、**HTTP Access Log（Common / Combined / Nginx / Envoy 纯词法零正则）**与**纯文本路由清单**——在本地确定性编译为高度贴合目标业务域、满足 OpSec 零泄露且经 `scene.Compile()`、`safejson`、`ouroboros-bridge sign-bundle`/`drift` 与 `ouroboros doctor -scenario` 强校验的 `scenario.json`，提供 **`ouroboros-forge diff`** 语义差异对比子命令（退出码 `0`/`1`/`2`）以及 **`ouroboros-forge canary` 子命令**，离线确定性生成 **7 种世界品牌化金丝雀诱饵资产**（`.env.production`、`kubeconfig.yaml`、`aws_credentials`、`docker_config.json`、`terraform.tfvars`、`ssh_config`、`architecture-canary.svg`）与 `canary-manifest.json`（完整技术规范详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)）。

---

## 1. 定位、架构边界与离线构建

### 1.1 与 `ouroboros-bridge` 的职责分工

Ouroboros v8.1.0 在离线策略与诱饵生成侧提供两枚互补的零依赖工具（全部 5 枚二进制版本统一为 `v8.1.0`）：

| 编译器组件 | 输入源 | 核心算法 | 典型产物与适用场景 |
| :--- | :--- | :--- | :--- |
| **`ouroboros-bridge`** (`v8.1.0`) | 内网授权预渗透报告（`zhuyin.assessment-bundle.v1` / `defense-report.v1` / 通用发现 JSON，`<= 16 MiB`）、治理文件与可选 `-nodes` 集群列表 | 6 规则 `TruthGate` + `UAFG v1.0` + Auto-Retire + 纯 Go Edmonds-Karp 最小割 + 8 项 `preflight` + `drift` 漂移审计 + `sign-bundle`/`verify-bundle` 签名分发 + **`mitigate` 零重构虚拟补丁编译器** | 输出 4+1 类防线产物（`scenario.json`、`nginx-defense.conf`、`envoy-routes.json`、`defense-plan.json`、可选 `federation-mesh.json`）、HMAC-SHA256 签名分发包 `ouroboros-bundle-v1` 与 `nginx`/`envoy`/`k8s-netpol`/`modsec` 虚拟补丁规则 |
| **`ouroboros-forge`** (`v8.1.0`) | 业务方既有 API 契约或真实抓包/日志（**5 种格式**：OpenAPI 3.x、Swagger 2.0、HAR 1.2、HTTP Access Log、纯文本路由清单，`<= 4 MiB`），以及任意已编译 `scenario.json` | `ParseAuto` 5 格式摄入 + HAR 零密钥剥离 + 纯词法 `{id}` 归一化 + 保留路由防冲突 + `safejson` 裁剪编译 + `diff` 语义对比 + `canary` 7 格式离线金丝雀合成（`internal/canary`, Channel 33） | 输出 OpSec 洁净的 **`scenario.json`**（`<= 32 KiB`）以及可布设至工作站/CI/CD/跳板机/文档库的 **7 格式金丝雀包 + `canary-manifest.json`** |

两枚编译器均严守 Ouroboros 全局安全不变量：**Go 1.22 纯标准库**（`go.mod` 零第三方依赖、零 CGO）、**零 `os/exec`**、**`internal/forge/parse.go` 与 `internal/canary/canary.go` 零 `regexp`**、**零运行时 LLM**、**零外部网络请求**。

### 1.2 编译、Diff 与离线金丝雀流水线总览

```mermaid
flowchart LR
    subgraph Input["5 种离线输入源 (<= 4 MiB, UTF-8)"]
        OAS["OpenAPI 3.x JSON"]
        SWG["Swagger 2.0 JSON"]
        HAR["HAR 1.2 JSON (零密钥剥离)"]
        LOG["HTTP Access Log (Common/Combined/Nginx/Envoy)"]
        RTE["纯文本路由清单 (METHOD /path)"]
    end

    subgraph Parse["1. 五格式零正则只读摄入 (internal/forge/parse.go)"]
        AUTO["ParseAuto / ParseFormat (BOM 裁剪 + JSON/词法前瞻探测)"]
        SPEC["规范化 Spec (纯词法 {id} 归一化 + 频次截断 <= 512 + 确定性排序)"]
        AUTO --> SPEC
    end

    subgraph Compile["2. 确定性场景编译 (internal/forge/compile.go)"]
        SVC["服务 Slug 提取 (2..16 项, 过滤通用段并中性补齐)"]
        RES["保留路径过滤 (17 精确路径 + 4 前缀 -> SkippedRoutes)"]
        NORM["路径参数规范化 ({param}/:param -> 静态前缀或安全替代)"]
        PRIO["高价值路由优先排序 (18 关键词 + 字母序, 上限 32)"]
        CHECK["safejson <= 32 KiB 裁剪 + scene.Compile() 强检"]
        SVC --> RES --> NORM --> PRIO --> CHECK
    end

    subgraph Out["3. 产物发布、语义 Diff、离线金丝雀与验证"]
        JSON["scenario.json (原子 O_EXCL 0644 或 stdout)"]
        DIFF["ouroboros-forge diff -old -new (双边 scene.Compile, 退出码 0/1/2)"]
        CAN["ouroboros-forge canary (7格式金丝雀 + manifest, Channel 33)"]
        OB["ouroboros doctor / check / serve [-modbus-listen -nats-listen -kafka-listen -mongo-listen -socks-listen -siem-* -evidence-key-file -mqtt-listen -grpc-listen -canary-key-file] & bridge drift / mitigate"]
        SIM["ouroboros-sim v8.1.0 (35项快测 + -gauntlet 5原型15路解耦有线+C9演练场)"]
    end

    OAS --> AUTO
    SWG --> AUTO
    HAR --> AUTO
    LOG --> AUTO
    RTE --> AUTO
    SPEC --> SVC
    CHECK --> JSON
    JSON --> DIFF
    JSON --> CAN
    JSON --> OB
    JSON --> SIM
```

### 1.3 离线零依赖构建

```bash
# 本地构建 ouroboros-forge v8.1.0（要求 Go 1.22+，零外部依赖）
go build -trimpath -o ouroboros-forge ./cmd/ouroboros-forge

# 生产静态构建（零 CGO）
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-forge ./cmd/ouroboros-forge

# 验证版本输出
./ouroboros-forge version
# 输出：ouroboros-forge v8.1.0 <go-version> <os>/<arch>
```

---

## 2. 五格式只读摄入、HAR 零密钥剥离与纯词法 Access Log 解析（`internal/forge/parse.go`）

### 2.1 内置容量上界与格式常量

| 常量名 | 值 | 说明 |
| :--- | :---: | :--- |
| `MaxInputBytes` | `4 << 20`（`4 MiB`） | 单次输入规格文件或 `stdin` 字节硬上限，超限立即拒绝防止解析 OOM |
| `MaxEndpoints` | `512` | 单次解析允许提取的最大路由端点上限（HAR 与 Access Log 按命中频次降序截断后按 `(Path, Method)` 规范排序） |
| `MaxLuresCap` | `32` | 生成 `custom_lures[]` 的绝对硬上限（与 `scene.Profile` 约束一致） |
| `FormatAuto` | `"auto"` | 自动探测全部 **5 种格式**（默认） |
| `FormatOpenAPI` | `"openapi"` | 显式按 OpenAPI 3.x JSON 解析 |
| `FormatSwagger` | `"swagger"` | 显式按 Swagger 2.0 JSON 解析 |
| `FormatHAR` | `"har"` | 显式按 HAR 1.2 JSON 抓包解析（零密钥剥离） |
| `FormatAccessLog` | `"accesslog"` | 显式按 Common / Combined / Nginx / Envoy HTTP 访问日志解析 |
| `FormatRoutes` | `"routes"` | 显式按纯文本路由清单解析 |

### 2.2 中间规格数据模型

所有 5 类解析器均将异构输入规约为统一的确定性内存结构体，并在返回前强制执行 **有效 UTF-8 校验**、**`Endpoints` 按 `(Path, Method)` 升序排序** 与 **`AuthSchemes` 按 `Name` 升序排序**：

- **`AuthScheme`**：`Name`、`Type`、`In`、`Scheme`（来自 OpenAPI `securitySchemes`、Swagger `securityDefinitions`，或 HAR 1.2 仅凭敏感请求头名推断）。
- **`Endpoint`**：`Method`、`Path`、`Summary`、`OperationID`、`Tags []string`、`Auth bool`。
- **`Spec`**：`Format`、`SpecVersion`、`Title`、`APIVersion`、`Description`、`BasePath`、`Hosts []string`、`AuthSchemes []AuthScheme`、`Endpoints []Endpoint`。

### 2.3 七类导出解析接口与 5 格式自动探测逻辑

| 导出函数 | 解析契约与安全规则 |
| :--- | :--- |
| `ParseOpenAPI(raw []byte) (*Spec, error)` | 解析 OpenAPI 3.x JSON：提取 `openapi`、`info`、`servers`、`paths`、`components.securitySchemes` 及全局/操作级 `security`。 |
| `ParseSwagger(raw []byte) (*Spec, error)` | 解析 Swagger 2.0 JSON（要求 `swagger == "2.0"`）：提取 `info`、`host`、`basePath`、`paths`、`securityDefinitions` 及 `security`。 |
| `ParseHAR(raw []byte) (*Spec, error)` | 解析 HAR 1.2 JSON（`log.entries[].request.{method,url,headers}`，`<= 4 MiB` + UTF-8）：**严格剥离全部 URL Query 参数、Fragment 与 Userinfo**；内部 `harHeader` 结构体**刻意省略 `value` 字段**，仅检查敏感头名（`Authorization`、`Proxy-Authorization`、`Cookie`、`X-API-Key`、`X-Auth-Token`）推断 `Endpoint.Auth` 与 `Spec.AuthSchemes`，确保**零真实会话密钥/Cookie/Token 字节进入 `Spec` 或编译产物**；路径动态段经纯词法归一化为 `{id}`；按命中频次截断至 `MaxEndpoints = 512`。 |
| `ParseAccessLog(raw []byte) (*Spec, error)` | **纯词法零 `regexp`** 解析 Apache Common / Combined、Nginx（含 `host="..."`）与 Envoy 访问日志：扫描引号请求行（`"METHOD /path?query HTTP/x"`）提取方法、主机与路径，剥离 query/fragment，动态段归一化为 `{id}`，按命中频次截断至 `MaxEndpoints = 512`，主机列表按命中频次降序 + 字典序输出。 |
| `ParseRoutes(raw []byte) (*Spec, error)` | 解析按行书写的 `METHOD /path`、`/path` 或完整 `http(s)://` URL 清单；跳过空行与 `#` 注释行。 |
| `ParseAuto(raw []byte) (*Spec, error)` | 剥离 UTF-8 BOM 与首尾空白：1) 若首字节为 `{`，探测顶层键 `"openapi"` → `ParseOpenAPI`、`"swagger"` → `ParseSwagger`、`"log"` 对象 → `ParseHAR`（未识别 JSON 对象直接报错）；2) 非 JSON 输入执行词法前瞻（检查前 32 条有效行是否含 `"METHOD ... HTTP/` 请求行），命中则交由 `ParseAccessLog`，否则交由 `ParseRoutes`。 |
| `ParseFormat(raw []byte, format string) (*Spec, error)` | 按 `auto` / `openapi` / `swagger` / `har` / `accesslog` / `routes` 分派对应解析器。 |

**纯词法零正则动态路径段归一化规则（HAR & Access Log 共用）**：
将路径中以下动态实体段自动折叠为 `{id}`，以聚合海量真实请求为简洁稳定的业务端点模板：
1. 纯十进制数字段（如 `/users/42` → `/users/{id}`）；
2. 标准 RFC 4122 UUID（`8-4-4-4-12` 十六进制，如 `/orders/550e8400-e29b-41d4-a716-446655440000` → `/orders/{id}`）；
3. 长度 `>= 16` 的纯十六进制串（如 MongoDB ObjectID / SHA 摘要 `/traces/0123456789abcdef` → `/traces/{id}`）。
同时**绝不误伤**短版本与业务标识段（如 `v1`、`v2`、`s3`、`a1`）。

仓库内置全部 **5 类**标准测试夹具可供直接试跑与参考：
- `internal/forge/testdata/sample-openapi3.json`
- `internal/forge/testdata/sample-swagger2.json`
- `internal/forge/testdata/sample-routes.txt`
- `internal/forge/testdata/sample.har`
- `internal/forge/testdata/sample-access.log`

---

## 3. 确定性场景编译算法（`internal/forge/compile.go`）与语义 Diff（`internal/forge/diff.go`）

### 3.1 确定性场景编译（`Compile`）

核心入口 **`func Compile(spec *Spec, opts ForgeOptions) (*CompileResult, error)`** 在纯内存中将 `*Spec` 编译为封闭 Schema 配置：
- **OpSec 零泄露画像派生**：严格满足 `safejson` `[a-z_]` 键名、零 `null` 切片、`omitempty` 省略及零 `helios`/`hl_sid`/`hlia`/`ouroboros`/`hlk` 残留；
- **服务拓扑 Slug 提取（2..16 项）**：过滤 `api`/`v1`/`v2`/`v3`/`rest`/`public`/`internal`，不足 `2` 项时确定性补齐 `edge-gateway`、`vault-broker`、`deploy-ctrl`、`snapshot-sync`；
- **保留路径保护（`SkippedRoutes`）**：自动跳过 17 项精确保留路径（`/`、`/favicon.ico`、`/robots.txt`、`/sitemap.xml`、`/.env`、`/.git/config`、`/openapi.json`、`/swagger.json`、`/login`、`/admin`、`/mcp`、`/api/v1/mcp`、`/graphql`、`/api/graphql`、`/api/v1/graphql`、`/api/v1/auth`、`/latest/meta-data`）与 4 项保留前缀（`/api/v1/auth/`、`/latest/meta-data/`、`/api/v1/namespaces/`、`/apis/apps/v1/namespaces/`）；
- **路径参数 `{param}` / `:param` 规范化**：优先保留首个参数前的静态目录前缀（配合 `LookupCustomLure` 前缀匹配），冲突时回退替换 `env`/`ns`/`tenant` → `prod`、`id`/`uid` → `1001`、其余 → `default`；
- **高价值关键词排序（18 关键词）与 `<= 32 KiB` 强检**：优先保留含 `admin`/`config`/`export`/`user`/`key`/`token`/`secret`/`internal`/`debug`/`backup`/`vault`/`credential`/`auth`/`billing`/`audit`/`deploy`/`role`/`iam` 的路由（上限 `32`），超 `scene.MaxConfigBytes (32 KiB)` 时从低优先级尾部裁剪，最终进程内执行 `scene.Compile(scenarioJSON)` 强检通过后返回。

### 3.2 语义化场景差异对比（`internal/forge/diff.go`）

在持续演进业务诱捕面时，运维与安全工程师常需要审查两份 `scenario.json`（如不同版本 OpenAPI、HAR 或 Access Log 编译产物）之间的精确语义差异：

- **导出 API**：`DiffScenarioFiles(oldPath, newPath string) (*ScenarioDiffReport, error)`、`DiffScenarios(oldRaw, newRaw []byte) (*ScenarioDiffReport, error)` 与 `(*ScenarioDiffReport).FormatText() string`。
- **安全读盘与双边强检**：`readScenarioFileNoSymlink` 对 `-old` 与 `-new` 均执行 `os.Lstat` 拒绝符号链接与非普通文件、`os.SameFile` 防 TOCTOU、`<= scene.MaxConfigBytes (32 KiB)` 有界读入及 UTF-8 校验，并双边调用 `scene.Compile` 验证两份配置均合法。
- **结构化差异维度（`ScenarioDiffReport`）**：
  - `old_world_id` / `new_world_id`、`old_bytes` / `new_bytes` / `bytes_delta`、`has_changes`；
  - `metadata_changes`：覆盖 `version`、`product`、`org`、`domain`、`server_header`、`token_prefix`、`cookie_name`、`seed`、`deep_loop_depth`、`org_mesh_enabled`、`regions`、`tiers`、`lure_accounts` 全部 13 项元数据与品牌/前缀变更；
  - `services_added` / `services_removed` / `services_changed`（按 `slug` 对比 `name`/`owner`/`port`/`summary`）；
  - `lures_added` / `lures_removed` / `lures_changed`（按 `path` 对比 `content_type`/`issue_token`/`category`/`body_template`）；
  - `hosts_added` / `hosts_removed`（`OrgMesh` 主机拓扑增删）。

---

## 4. `ouroboros-forge` 完整 CLI 参考与退出码契约

`cmd/ouroboros-forge`（`v8.1.0`）仅使用标准库 `flag.FlagSet`，提供 **5 个**子命令：

| 子命令 | 用途 | 完整语法 |
| :--- | :--- | :--- |
| `version` | 输出版本（`v8.1.0`）、Go 版本与目标平台 | `ouroboros-forge version` |
| `inspect` | 解析并审查输入规格/HAR/日志的摘要、认证方案与端点统计（不写出场景文件） | `ouroboros-forge inspect -input <file\|-> [-format auto\|openapi\|swagger\|har\|accesslog\|routes] [-json]` |
| `compile` | 将 5 种输入源之一编译为通过 `scene.Compile()` 强检的 `scenario.json` | `ouroboros-forge compile -input <file\|-> [-format auto\|openapi\|swagger\|har\|accesslog\|routes] [options]` |
| `diff` | 双边 `scene.Compile()` 校验并输出两份 `scenario.json` 的语义差异报告（退出码 `0`=无差异、`1`=有差异、`2`=错误） | `ouroboros-forge diff -old <a.json> -new <b.json> [-json]` |
| `canary` | 基于目标场景离线确定性合成 **7 格式金丝雀诱饵资产**（`ChannelCanary = 33`）与 `canary-manifest.json`（完整规范见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)） | `ouroboros-forge canary [-scenario <file>] [-format all\|env,kubeconfig,aws,docker,terraform,ssh_config,svg] [-out <dir\|->] [-campaign canary-plant] [-base-url <url>] [-dns-zone <zone>] [-canary-key-file <file>] [-json]` |

### 4.1 `compile` 全量参数表

| 参数 | 类型 | 默认值 | 说明与约束 |
| :--- | :--- | :---: | :--- |
| `-input` | `string` | **必填** | 输入规格/HAR/日志文件路径，或 `"-"` 表示从 `stdin` 读取（硬上限 `4 MiB`） |
| `-format` | `string` | `"auto"` | 输入格式：`auto` \| `openapi` \| `swagger` \| `har` \| `accesslog` \| `routes` |
| `-domain` | `string` | 自动派生 | 覆写伪装内部域名 |
| `-product` | `string` | 自动派生 | 覆写伪装产品名 |
| `-org` | `string` | 自动派生 | 覆写伪装组织名 |
| `-cookie-name` | `string` | 自动派生 | 覆写会话 Cookie 名（`2..24` 字符 `[a-z0-9_-]`，严禁默认泄露词） |
| `-token-prefix` | `string` | 自动派生 | 覆写 HoneyToken 基准前缀（`2..8` 位小写字母或数字，避开 `hlk`） |
| `-server-header` | `string` | `"nginx/1.24.0"` | 覆写诱捕面 HTTP `Server` 响应头 |
| `-seed` | `uint64` (`uint32`) | `0`（确定性派生） | 指定世界合成根种子；为 `0` 时依据规格内容确定性哈希派生非零种子 |
| `-deep-loop-depth` | `int` | `4` | 首次触发 `deep_loop_engaged` 的深度里程碑（`2..64`） |
| `-max-lures` | `int` | `32` | 生成 `custom_lures[]` 的最大条目数（`1..32`） |
| `-enable-org-mesh` | `bool` | `false` | 是否启用 `OrgMesh` 自动合成 6 个 OpSec 洁净内网子域 |
| `-out` | `string` | `"scenario.json"` | 输出路径：普通文件采用原子 `O_WRONLY\|O_CREATE\|O_EXCL`（`0644`）防误覆盖；`"-"` 输出至 `stdout` |

### 4.2 `inspect`、`diff` 与 `canary` 参数表

- **`inspect`**：`-input <file|->`（必填）、`-format auto|openapi|swagger|har|accesslog|routes`（默认 `auto`）、`-json`（默认 `false`）。
- **`diff`**：`-old <baseline.json>`（必填，拒符号链接）、`-new <updated.json>`（必填，拒符号链接）、`-json`（默认 `false`，输出 `ScenarioDiffReport` JSON）。
- **`canary`**：`-scenario <file>`（空默认内置 `config.Default`，非符号链接 `<= 32 KiB`）、`-format`（默认 `all`，或逗号分隔 `env,kubeconfig,aws,docker,terraform,ssh_config,svg`）、`-out`（默认 `-` 仅 stdout 预览；目录路径由 `canary.WritePack` 拒符号链接并原子 `0644` 落盘）、`-campaign`（默认 `canary-plant`）、`-base-url`（仅 `http://`/`https://`）、`-dns-zone`（合法域名拒 IP）、`-canary-key-file`（`0600` 32..128B 共享 HMAC 密钥，用后 `defer clear` 擦除）、`-json`（输出 `ouroboros-canary-manifest-v1` JSON，绝不落盘原始密钥）。

### 4.3 退出码契约

| 子命令 | 退出码 `0` | 退出码 `1` | 退出码 `2` |
| :--- | :--- | :--- | :--- |
| `version` / `inspect` / `compile` | 执行成功 | 编译失败、`scene.Compile()` 未通过或目标文件已存在（`O_EXCL`）/ 落盘失败 | 用法错误、缺失 `-input`、文件超 `4 MiB`、非法 UTF-8 或格式无法解析 |
| `diff` | **两份场景语义完全一致（`has_changes == false`）** | **检测到语义差异（`has_changes == true`，便于 CI 漂移门禁）** | **CLI 参数非法、文件不存在、符号链接、超 `32 KiB` 或任一方 `scene.Compile()` 失败** |
| `canary` | **资产合成与可选落盘成功** | **`WritePack` 落盘或 stdout 写入失败（含符号链接目录/目标文件拒覆写）** | **CLI 参数非法、非法 `-format`、`-scenario` 编译失败、`-canary-key-file` 权限/符号链接/长度不合规或生成校验失败** |

---

## 5. 端到端实战工作流（5 格式编译 → 语义 Diff → 离线金丝雀 → Doctor/Check 预检 → 仿真/演练验收）

### 5.1 从 HAR 1.2 抓包与 Nginx/Envoy Access Log 离线编译、对比差异并生成金丝雀包

```bash
# 1) 审查 HAR 1.2 抓包（零密钥剥离，Authorization/Cookie 值绝不进入 Spec）
./ouroboros-forge inspect -input internal/forge/testdata/sample.har -json

# 2) 从 HAR 1.2 编译 OpSec 洁净企业场景
./ouroboros-forge compile \
  -input internal/forge/testdata/sample.har \
  -format har \
  -domain ledger-ops.internal \
  -product "Ledger Core Gateway" \
  -cookie-name ledger_sid \
  -token-prefix lgk \
  -enable-org-mesh \
  -out ./ledger-har.json

# 3) 从 HTTP Access Log（Common / Combined / Nginx / Envoy）自动探测并编译
./ouroboros-forge compile \
  -input internal/forge/testdata/sample-access.log \
  -format auto \
  -domain ledger-ops.internal \
  -product "Ledger Core Gateway" \
  -cookie-name ledger_sid \
  -token-prefix lgk \
  -enable-org-mesh \
  -out ./ledger-log.json

# 4) 语义对比两份已编译场景（退出码 0=无差异, 1=有差异, 2=错误）
./ouroboros-forge diff -old ./ledger-har.json -new ./ledger-log.json
./ouroboros-forge diff -old ./ledger-har.json -new ./ledger-log.json -json | jq '{has_changes, bytes_delta, lures_added, lures_removed}'

# 5) 基于已编译场景一键合成 7 格式离线金丝雀资产包
./ouroboros-forge canary -scenario ./ledger-har.json -format all -campaign ledger-ci-q4 -out ./out/canaries -json
```

### 5.2 无缝接入 `ouroboros doctor`、`check`、`serve` 与 `ouroboros-sim v8.1.0`

```bash
# 1) 上线前 OpSec 自检与主引擎静态预检
./ouroboros doctor -scenario ./ledger-har.json
./ouroboros check  -scenario ./ledger-har.json -epoch-interval 1h -epoch-grace 2 -log-format ocsf

# 2) 5 原型 15 路解耦有线诱饵（+ SSH 16）+ C9 OCI Registry v2 自主攻击演练场与 35 项快测回归验证
./ouroboros-sim -gauntlet -scenario ./ledger-har.json
./ouroboros-sim -scenario ./ledger-har.json -json
```

### 5.3 模糊测试与微基准回归

`internal/forge/fuzz_test.go` 内置 **2 个**原生 Go 模糊测试目标——`FuzzForgeParseAuto` 与 `FuzzForgeParseHARAndAccessLog`，`internal/canary/fuzz_test.go` 内置 **`FuzzCanaryGenerate`（Fuzz #33）**（全仓 **50 个** `func Fuzz*` 目标之三）；`internal/forge/bench_test.go` 与 `internal/canary/bench_test.go` 内置 **5 项**微基准（全仓 **31 包 81 项**详见 [量化性能基准报告](benchmarks.md)）：

```bash
go test -race -count=1 ./internal/forge/... ./internal/canary/... ./cmd/ouroboros-forge/...
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./internal/forge ./internal/canary
go test -fuzz=FuzzForgeParseAuto           -fuzztime=5s ./internal/forge
go test -fuzz=FuzzForgeParseHARAndAccessLog -fuzztime=5s ./internal/forge
go test -fuzz=FuzzCanaryGenerate           -fuzztime=5s ./internal/canary
```

---

## 6. 相关文档

- **v8.1.0 纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（`internal/modbusdecoy`, 包 #40 + `-modbus-listen` + Channel 42）与 MITRE ATT&CK Navigator Layer v4.5 双端同构导出（`internal/forensics/navigator.go` 第 13 种离线格式 + 第 23 号控制面端点 `GET|HEAD /control/export/attack-navigator.json` + Console UI 第 5 处 CSP 模块 `#exportNavigator`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 包 #39 + `-nats-listen` `:4222` + Channel 40）与 C9 OCI Container Registry v2 镜像仓库蜜罐面（`internal/site/registry_decoy.go` + Channel 41 + C5 纯 Docker Engine 5 路由收窄 + USTAR `.tar.gz < 2 KiB` SHA-256 100% 自洽）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 包 #38 + Channel 39）与 OASIS SARIF 2.1.0 离线/在线标准互操作导出（`internal/forensics/sarif.go` + `GET|HEAD /control/export/sarif.json` + Console UI 第 5 处 CSP 模块 `#exportSARIF`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 引入的纯 Go MongoDB Wire Protocol + BSON 1.1 文档库诱饵（`internal/mongodecoy`, 包 #37 + Channel 38）与自主 AI 攻击智能体行为指纹与自主度评分引擎（`internal/engine/profile.go` + `GET|HEAD /control/agent-profiles` + Console UI 第 7 处 CSP 模块）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 引入的纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 包 #36 + Channel 37）与零重构虚拟补丁及主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations`）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 引入的实时多格式 SIEM/SOAR 导出器（`internal/siem` 包 #35）与密码学签名事件取证归档包（`ouroboros-evidence-v1` + `GET|HEAD /control/incident-bundle.tar.gz` + `ouroboros verify-evidence`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 引入的纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy` + Channel 35）与 C8 AI Agent 认知陷阱 / A2A & LLMs 发现蜜罐面（`internal/site/agent_trap.go` + Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 引入的纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy` + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 引入的离线 7 格式金丝雀诱饵资产生成器（`internal/canary` + `ouroboros-forge canary` + Channel 33）与 OASIS TAXII 2.1 只读威胁情报服务端**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 引入的 AMQP 0-9-1 消息队列诱饵、合成 Search 集群诱饵与全栈 14 项 ATT&CK 观测升级**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 引入的签名策略分发包（`internal/bundle`）、联邦集群指挥面（`/federation/bundle` + `/control/cluster`）与边缘远程防回滚热更新**详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 **15 路解耦有线（+ SSH 16）**演练场（+ C9 OCI Registry v2）与纯 SVG 攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- Vault/Consul/etcd 云密钥控制面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Modbus-TCP、NATS/JetStream、Kafka Broker、MongoDB Wire、Redis RESP、PostgreSQL Wire、ESMTP/SMTP、RFC 4511 LDAPv3 与 Memcached ASCII 诱捕详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10 诱饵、Docker Engine 容器逃逸诱捕（C5 收窄 5 路由）与 `ouroboros doctor`（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，期望 **78 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 原生 TLS JA4 指纹、RFC 6455 WebSocket 诱捕、`GET /mcp` SSE、24/7 日志轮转与 Sim CI/CD 回归闸门详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦、合成 AI 网关/RAG 与 **14 项冻结 MITRE ATT&CK v15.1 / 31 规范协议 / 13 种离线格式（含 `attack-navigator`）**离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 外带 UDP DNS 金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- Fail-Open 远程签名拉取、`Authorization: ApiKey` 提取、突发自动分流、原生 TLS、多诱饵高可用池与 L3/L4 自适应 Tarpit 边缘代理详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- 预渗透策略编译、`mitigate` 零重构虚拟补丁、`sign-bundle`/`verify-bundle`、`-nodes` 联邦拓扑、8 项 `preflight`、`drift` 审计与 `-gauntlet` 详见 [Bridge 与 Sim 指南](bridge.md)。
- `custom_lures[]` 渲染规则、C1..C9 路由面与 OpSec 净化详见 [欺骗面与因果循环设计](deception-design.md)。
- 完整构建与生产部署清单详见 [构建与生产部署指南](deployment.md)。
- **31 包 81 项微基准**、`ouroboros-sim v8.1.0` **35 项快测**与 `-gauntlet` 实测详见 [量化性能基准报告](benchmarks.md)。
- 4 MiB 摄入边界、HAR 零密钥剥离与安全不变量详见 [安全边界与合规](../SECURITY.md)。
