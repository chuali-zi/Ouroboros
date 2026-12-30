# Ouroboros v4.0.0 离线 OpenAPI / Swagger 场景编译器指南（`ouroboros-forge`）

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面协议诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [Bridge 与 Sim 指南](bridge.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档为 **Ouroboros v4.0.0**（始于 v3.0.0）离线 API 规格场景编译器 **`ouroboros-forge`**（`internal/forge` + `cmd/ouroboros-forge`，统一版本 **`v4.0.0`**）提供完整的技术规范与操作手册。该工具可将任意企业现有的 **OpenAPI 3.x JSON**、**Swagger 2.0 JSON** 或**纯文本路由清单**在本地确定性编译为高度贴合目标业务域、满足 OpSec 零泄露且经 `scene.Compile()` 与 `safejson` 强校验的 `scenario.json`，实现分钟级定制拟真业务诱捕面。

---

## 1. 定位、架构边界与离线构建

### 1.1 与 `ouroboros-bridge` 的职责分工

Ouroboros v4.0.0 在离线策略生成侧提供两枚互补的零依赖编译工具（全部 5 枚二进制版本统一为 `v4.0.0`）：

| 编译器组件 | 输入源 | 核心算法 | 典型产物与适用场景 |
| :--- | :--- | :--- | :--- |
| **`ouroboros-bridge`** (`v4.0.0`) | 内网授权预渗透报告（`zhuyin.assessment-bundle.v1` / `defense-report.v1` / 通用发现 JSON，`<= 16 MiB`）与治理文件 | 6 规则 `TruthGate` + `UAFG v1.0` + Auto-Retire + 纯 Go Edmonds-Karp 最小割 + 7 项 `preflight` | 输出 4 类联防产物（`scenario.json`、`nginx-defense.conf`、`envoy-routes.json`、`defense-plan.json`），用于漏洞发现后的紧急动态免疫与治理闭环 |
| **`ouroboros-forge`** (`v4.0.0`) | 业务方既有 API 契约（OpenAPI 3.x JSON、Swagger 2.0 JSON、纯文本路由清单，`<= 4 MiB`） | `ParseAuto` 多格式摄入 + 保留路由防冲突 + `{param}` 规范化 + 高价值路由优先级排序 + `safejson` 裁剪编译 | 输出单份 OpSec 洁净的 **`scenario.json`**（`<= 32 KiB`），无需先执行渗透测试即可为任意内部业务系统快速克隆高仿真诱捕面 |

两枚编译器均严守 Ouroboros 全局安全不变量：**Go 1.22 纯标准库**（`go.mod` 零第三方依赖、零 CGO）、**零 `os/exec`**、**零运行时 LLM**、**零外部网络请求**。

### 1.2 编译流水线总览

```mermaid
flowchart LR
    subgraph Input["离线 API 规格输入 (<= 4 MiB, UTF-8)"]
        OAS["OpenAPI 3.x JSON"]
        SWG["Swagger 2.0 JSON"]
        RTE["纯文本路由清单 (METHOD /path)"]
    end

    subgraph Parse["1. 多格式只读摄入 (internal/forge/parse.go)"]
        AUTO["ParseAuto / ParseFormat (BOM 裁剪 + 顶层字段探测)"]
        SPEC["规范化 Spec (Endpoints 按 Path/Method 确定性排序)"]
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

    subgraph Out["3. 下游消费与运行"]
        JSON["scenario.json (原子 O_EXCL 0644 或 stdout)"]
        OB["ouroboros check & serve"]
        SIM["ouroboros-sim 回归验证"]
    end

    OAS --> AUTO
    SWG --> AUTO
    RTE --> AUTO
    SPEC --> SVC
    CHECK --> JSON
    JSON --> OB
    JSON --> SIM
```

### 1.3 离线零依赖构建

```bash
# 本地构建 ouroboros-forge v4.0.0（要求 Go 1.22+，零外部依赖）
go build -trimpath -o ouroboros-forge ./cmd/ouroboros-forge

# 生产静态构建（零 CGO）
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-forge ./cmd/ouroboros-forge

# 验证版本输出
./ouroboros-forge version
# 输出：ouroboros-forge v4.0.0 <go-version> <os>/<arch>
```

---

## 2. 多格式只读摄入与 `ParseAuto` 契约（`internal/forge/parse.go`）

### 2.1 内置容量上界与格式常量

| 常量名 | 值 | 说明 |
| :--- | :---: | :--- |
| `MaxInputBytes` | `4 << 20`（`4 MiB`） | 单次输入规格文件或 `stdin` 字节硬上限，超限立即拒绝防止解析 OOM |
| `MaxEndpoints` | `512` | 单次解析允许提取的最大路由端点上限 |
| `MaxLuresCap` | `32` | 生成 `custom_lures[]` 的绝对硬上限（与 `scene.Profile` 约束一致） |
| `FormatAuto` | `"auto"` | 自动探测格式（默认） |
| `FormatOpenAPI` | `"openapi"` | 显式按 OpenAPI 3.x JSON 解析 |
| `FormatSwagger` | `"swagger"` | 显式按 Swagger 2.0 JSON 解析 |
| `FormatRoutes` | `"routes"` | 显式按纯文本路由清单解析 |

### 2.2 中间规格数据模型

所有解析器均将异构输入规约为统一的确定性内存结构体，并在返回前强制执行 **有效 UTF-8 校验**、**`Endpoints` 按 `(Path, Method)` 升序排序** 与 **`AuthSchemes` 按 `Name` 升序排序**：

- **`AuthScheme`**：`Name`、`Type`、`In`、`Scheme`（提取自 OpenAPI `components.securitySchemes` 或 Swagger `securityDefinitions`）。
- **`Endpoint`**：`Method`、`Path`、`Summary`、`OperationID`、`Tags []string`、`Auth bool`。
- **`Spec`**：`Format`、`SpecVersion`、`Title`、`APIVersion`、`Description`、`BasePath`、`Hosts []string`、`AuthSchemes []AuthScheme`、`Endpoints []Endpoint`。

### 2.3 五类导出解析接口与探测逻辑

| 导出函数 | 解析契约与校验规则 |
| :--- | :--- |
| `ParseOpenAPI(raw []byte) (*Spec, error)` | 解析 OpenAPI 3.x JSON：提取 `openapi`、`info`、`servers`（解析主机列表与基准路径）、`paths`、`components.securitySchemes` 及全局/操作级 `security`。 |
| `ParseSwagger(raw []byte) (*Spec, error)` | 解析 Swagger 2.0 JSON（要求 `swagger == "2.0"`）：提取 `info`、`host`、`basePath`、`paths`、`securityDefinitions` 及 `security`。 |
| `ParseRoutes(raw []byte) (*Spec, error)` | 解析按行书写的 `METHOD /path` 或 `/path` 清单；若行内包含完整 `http://` 或 `https://` URL 则自动提取主机至 `Hosts` 并保留路径部分；跳过空行与 `#` 注释行；有效端点数为 `0` 时返回错误。 |
| `ParseAuto(raw []byte) (*Spec, error)` | 先剥离 UTF-8 BOM 与首尾空白；若首字节为 `{`，探测顶层键 `"openapi"` 或 `"swagger"` 并分派至对应 JSON 解析器（遇到无法识别的 JSON 对象直接报错，避免误当纯文本吞入）；否则自动交由 `ParseRoutes` 解析。 |
| `ParseFormat(raw []byte, format string) (*Spec, error)` | 根据 `auto` / `openapi` / `swagger` / `routes` 分派对应解析器。 |

仓库内置了三类标准测试夹具可供直接试跑与参考：
- `internal/forge/testdata/sample-openapi3.json`
- `internal/forge/testdata/sample-swagger2.json`
- `internal/forge/testdata/sample-routes.txt`

---

## 3. 确定性场景编译算法（`internal/forge/compile.go`）

核心入口 **`func Compile(spec *Spec, opts ForgeOptions) (*CompileResult, error)`** 在纯内存中将 `*Spec` 编译为可直接交付 `ouroboros serve -scenario` 的封闭 Schema 配置：

- **`ForgeOptions`**：支持覆写 `Domain`、`Product`、`Org`、`CookieName`、`TokenPrefix`、`ServerHeader`、`Seed`（`uint32`）、`DeepLoopDepth`、`EnableOrgMesh` 与 `MaxLures`。未显式指定时基于 `Spec` 元数据与域名确定性派生。
- **`CompileResult`**：返回 `Profile`（`scene.Profile`）、`ScenarioJSON`（优先双空格缩进格式化 JSON，超出 `32 KiB` 预算时自动回退为紧凑合法 JSON）、`CompiledWorld`（已通过 `scene.Compile` 的不可变 `*scene.World`）、`SkippedRoutes`（因冲突被跳过的保留路径列表）、`LuresCount` 与 `ServicesCount`。

### 3.1 OpSec 零泄露画像派生

编译产出的 `scene.Profile` 严格满足：
1. **封闭 JSON Schema 兼容**：所有键名严格符合 `[a-z_]`，绝不输出 `null` 切片，可选字段（`cookie_name`、`hosts`、`enable_org_mesh`、`custom_lures`）按 `omitempty` 省略。
2. **零品牌指纹残留**：自动派生的产品名、组织名、内部域名、Cookie 名、令牌前缀、服务列表与诱饵正文严禁泄露 `helios`、`hl_sid`、`hlia`、`ouroboros` 或默认前缀 `hlk`。

### 3.2 服务拓扑 Slug 提取（2..16 项）

编译器从 `Spec.Endpoints` 的路径前缀段与 `Tags` 提取 **`2..16`** 个去重业务服务 Slug：
- 自动过滤无业务语义的通用路由前缀段：`api`、`v1`、`v2`、`v3`、`rest`、`public`、`internal`；
- 若输入接口较少导致提取出的唯一服务不足 `2` 个，按确定性顺序以中性基础设施名称自动补齐至至少 `2` 个：**`edge-gateway`**、**`vault-broker`**、**`deploy-ctrl`**、**`snapshot-sync`**。

### 3.3 内置保留路径保护（`SkippedRoutes`）

为防止业务 API 中的自定义诱饵覆盖 Ouroboros 主引擎的侦察面、多协议诱捕面与云元数据/K8s 诱捕面，以下内置保留路径在编译期会被自动跳过，并透明记录于 `CompileResult.SkippedRoutes`：

| 保护类别 | 受保护的保留路径清单 |
| :--- | :--- |
| **精确路径（17 项）** | `/`、`/favicon.ico`、`/robots.txt`、`/sitemap.xml`、`/.env`、`/.git/config`、`/openapi.json`、`/swagger.json`、`/login`、`/admin`、`/mcp`、`/api/v1/mcp`、`/graphql`、`/api/graphql`、`/api/v1/graphql`、`/api/v1/auth`、`/latest/meta-data` |
| **路径前缀（4 项）** | `/api/v1/auth/`、`/latest/meta-data/`、`/api/v1/namespaces/`、`/apis/apps/v1/namespaces/` |

### 3.4 路径参数 `{param}` / `:param` 规范化

由于 `scene.CustomLure.Path` 要求具体合法路径且运行时 `World.LookupCustomLure` 支持**先精确匹配、再按目录段前缀匹配**，编译器对包含 `{param}`（OpenAPI/Swagger 风格）或 `:param`（路由框架风格）的模板路径采用两级规范化策略：

1. **优先保留首个参数前的静态目录前缀**：例如 `/internal/users/{user_id}/keys` 优先收敛为 `/internal/users`（若合法且未与保留路径或已有诱饵冲突），从而借助 `LookupCustomLure` 的目录段前缀匹配自动捕获任意具体 ID（如 `/internal/users/42/keys`、`99/keys`）。
2. **安全具体段替代回退**：若静态前缀为空、命中保留路径或与已注册诱饵重复，则将占位参数确定性替换为安全具体段：
   - 参数名语义指向环境/命名空间/租户（`env` / `ns` / `tenant`）→ 替换为 **`prod`**；
   - 参数名语义指向标识符（`id` / `uid`）→ 替换为 **`1001`**；
   - 其余参数 → 替换为 **`default`**。

### 3.5 高价值路由优先级排序、令牌注入与 `<= 32 KiB` 强检

1. **高价值关键词优先排序**：路径命中以下 **18 个高价值安全关键词** 之一时获得高优先级（同优先级按路径字母序稳定打破平局）：
   `admin`、`config`、`export`、`user`、`key`、`token`、`secret`、`internal`、`debug`、`backup`、`vault`、`credential`、`auth`、`billing`、`audit`、`deploy`、`role`、`iam`。
2. **数量上限与诱饵模板合成**：最多保留 `min(opts.MaxLures, 32)` 条自定义诱饵（默认上限 `32`）。高价值路由自动设置 **`issue_token: true`**，并在紧凑合法 JSON 正文（单条严格 `<= 2048` 字节）中嵌入 `{{TOKEN}}`、`{{JWT}}` 以及 `{{DOMAIN}}`、`{{SERVICE_ID}}`、`{{SECRET_ID}}`、`{{DEPTH}}` 占位符，使攻击方在触碰任意高价值业务克隆端点时即刻获发绑定当前战役的 24B 多形态 HoneyToken。
3. **`<= 32 KiB` 裁剪与 `scene.Compile()` 强校验**：序列化为 `ScenarioJSON` 后若超过 `scene.MaxConfigBytes`（`32 KiB`），编译器按优先级从低到高逐条裁剪尾部低优先级诱饵直至满足 `<= 32 KiB`，最终在进程内直接调用 **`scene.Compile(scenarioJSON)`**（内含 `safejson.Decode` 封闭 Schema 校验）验证 100% 可加载后才返回成功。

---

## 4. `ouroboros-forge` 完整 CLI 参考与退出码契约

`cmd/ouroboros-forge`（`v4.0.0`）仅使用标准库 `flag.FlagSet`，提供 3 个子命令：

| 子命令 | 用途 | 完整语法 |
| :--- | :--- | :--- |
| `version` | 输出版本（`v4.0.0`）、Go 版本与目标平台 | `ouroboros-forge version` |
| `inspect` | 解析并审查输入 API 规格的摘要、认证方案与端点统计（不写出场景文件） | `ouroboros-forge inspect -input <file\|-> [-format auto\|openapi\|swagger\|routes] [-json]` |
| `compile` | 将 API 规格编译为通过 `scene.Compile()` 强检的 `scenario.json` | `ouroboros-forge compile -input <file\|-> [options]` |

### 4.1 `compile` 全量参数表

| 参数 | 类型 | 默认值 | 说明与约束 |
| :--- | :--- | :---: | :--- |
| `-input` | `string` | **必填** | 输入规格文件路径，或 `"-"` 表示从标准输入 `stdin` 读取（硬上限 `4 MiB`） |
| `-format` | `string` | `"auto"` | 输入格式：`auto` \| `openapi` \| `swagger` \| `routes` |
| `-domain` | `string` | 自动派生 | 覆写伪装内部域名（未指定时优先取自规格 `servers`/`host`，否则基于产品名派生） |
| `-product` | `string` | 自动派生 | 覆写伪装产品名（未指定时优先取自 `info.title`） |
| `-org` | `string` | 自动派生 | 覆写伪装组织名 |
| `-cookie-name` | `string` | 自动派生 | 覆写会话 Cookie 名（`2..24` 字符 `[a-z0-9_-]`，严禁使用默认泄露词） |
| `-token-prefix` | `string` | 自动派生 | 覆写 HoneyToken 基准前缀（`2..8` 位小写字母或数字，避开 `hlk`） |
| `-server-header` | `string` | `"nginx/1.24.0"` | 覆写诱捕面 HTTP `Server` 响应头 |
| `-seed` | `uint` (`uint32`) | `0`（确定性派生） | 指定世界合成根种子；为 `0` 时依据规格内容确定性哈希派生非零种子 |
| `-deep-loop-depth` | `int` | `4` | 首次触发 `deep_loop_engaged` 的深度里程碑（`2..64`） |
| `-max-lures` | `int` | `32` | 生成 `custom_lures[]` 的最大条目数（上限钳制于 `MaxLuresCap = 32`） |
| `-enable-org-mesh` | `bool` | `false` | 是否启用 `OrgMesh` 自动合成 6 个 OpSec 洁净内网子域 |
| `-out` | `string` | `"scenario.json"` | 输出路径：普通文件路径采用原子 **`O_WRONLY\|O_CREATE\|O_EXCL`（权限 `0644`）** 防止误覆盖既有文件；传入 `"-"` 将纯 JSON 输出至 `stdout` |

### 4.2 `inspect` 全量参数表

| 参数 | 类型 | 默认值 | 说明 |
| :--- | :--- | :---: | :--- |
| `-input` | `string` | **必填** | 输入规格文件路径或 `"-"`（`stdin`） |
| `-format` | `string` | `"auto"` | 输入格式：`auto` \| `openapi` \| `swagger` \| `routes` |
| `-json` | `bool` | `false` | 以双空格缩进格式化 JSON 输出解析结果，便于 CI 流水线审计与人工阅读 |

### 4.3 退出码契约

| 退出码 | 含义 | 典型触发场景 |
| :---: | :--- | :--- |
| **`0`** | 执行成功 | `version` 正常输出、`inspect` 解析通过、`compile` 编译经 `scene.Compile()` 验证并写出成功 |
| **`1`** | 编译或落盘错误 | 输入内容无法构成合法 `scene.Profile`、`scene.Compile()` 失败、目标文件已存在（`O_EXCL` 拒绝覆盖）或磁盘写入失败 |
| **`2`** | CLI 用法或输入读取错误 | 未知子命令/非法标志、缺少必填 `-input`、文件不存在、输入超 `4 MiB`、非法 UTF-8 或格式无法解析 |

---

## 5. 端到端实战工作流（编译 → 预检 → 启动 → 仿真验收）

### 5.1 审查与编译 OpenAPI 3.0 / Swagger 2.0 / 纯文本路由清单

```bash
# 1) 审查 OpenAPI 3.0 规格结构（可加 -json 供 CI 解析）
./ouroboros-forge inspect -input internal/forge/testdata/sample-openapi3.json -json

# 2) 从 OpenAPI 3.0 编译自定义企业场景（开启 OrgMesh 多主机拓扑）
./ouroboros-forge compile \
  -input internal/forge/testdata/sample-openapi3.json \
  -format auto \
  -domain ledger-ops.internal \
  -product "Ledger Core Gateway" \
  -org "Ledger Financial Systems" \
  -cookie-name ledger_sid \
  -token-prefix lgk \
  -enable-org-mesh \
  -max-lures 24 \
  -out ./ledger-scenario.json

# 3) 从 Swagger 2.0 或纯文本路由清单经 stdin 管道直接编译并输出至 stdout
cat internal/forge/testdata/sample-routes.txt \
  | ./ouroboros-forge compile -input - -format routes -domain mesh-api.internal -out - \
  | jq '{version, product, domain, token_prefix, services: (.services | length), custom_lures: (.custom_lures | length)}'
```

### 5.2 无缝接入 `ouroboros check`、`serve` 与 `ouroboros-sim`

```bash
# 1) 使用主引擎静态预检（验证 safejson、scene.Compile 与纪元/遥测参数）
./ouroboros check \
  -scenario ./ledger-scenario.json \
  -epoch-interval 1h \
  -epoch-grace 2 \
  -log-format ocsf

# 2) 全栈 10 项专项回归验证（确认自定义场景 100% 通过门禁，含 AI 网关/RAG 与双节点联邦）
./ouroboros-sim \
  -scenario ./ledger-scenario.json \
  -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true \
  -redis=true -pg=true -dns=true -labyrinth=true \
  -ai-gateway=true -federation=true -json

# 3) 启动高仿真业务克隆诱捕节点
./ouroboros serve \
  -scenario ./ledger-scenario.json \
  -listen 127.0.0.1:8080 \
  -console 127.0.0.1:8081 \
  -epoch-interval 1h \
  -epoch-grace 2 \
  -log ./ledger-ocsf.jsonl \
  -log-format ocsf
```

### 5.3 模糊测试与微基准回归

`internal/forge/fuzz_test.go` 内置原生 Go 模糊测试目标 **`FuzzForgeParseAuto`**（全仓 **16 个** `func Fuzz*` 目标之一），`internal/forge/bench_test.go` 内置 3 项微基准（v4.0.0 实测 `BenchmarkForgeCompileOpenAPI3`: `1.07 ms/op`、`BenchmarkForgeCompileRoutes`: `556.24 µs/op`，详见 [量化性能基准报告](benchmarks.md)）：

```bash
go test -race -count=1 ./internal/forge/... ./cmd/ouroboros-forge/...
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./internal/forge
go test -fuzz=FuzzForgeParseAuto -fuzztime=5s ./internal/forge
```

---

## 6. 相关文档

- 多节点 HMAC 联邦裁决网、认知摩擦、合成 AI 网关/RAG 与离线 ATT&CK 取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 外带 UDP DNS 金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- Fail-Open L1–L4 影子分流边缘代理详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- 预渗透报告到 4 目标防御产物编译器详见 [Bridge 与 Sim 指南](bridge.md)。
- `custom_lures[]` 渲染规则、云元数据/K8s/Git/S3/AI 网关保留路由与 OpSec 净化详见 [欺骗面与因果循环设计](deception-design.md)。
- 完整构建与生产部署清单详见 [构建与生产部署指南](deployment.md)。
- **12 包 39 项微基准**与 `ouroboros-sim v4.0.0` 实测详见 [量化性能基准报告](benchmarks.md)。
- 4 MiB 摄入边界与安全不变量详见 [安全边界与合规](../SECURITY.md)。
