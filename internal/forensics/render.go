package forensics

import (
	"bytes"
	"crypto/sha1"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Dedicated RFC 4122 UUIDv5 namespace for Ouroboros offline forensics Sigma v2 rules:
// 7c9e6679-7425-40de-944b-e07fc1f90ae7.
var forensicsSigmaNamespace = [16]byte{
	0x7c, 0x9e, 0x66, 0x79,
	0x74, 0x25,
	0x40, 0xde,
	0x94, 0x4b,
	0xe0, 0x7f, 0xc1, 0xf9, 0x0a, 0xe7,
}

const (
	maxMarkdownIOCRows  = 128
	maxSigmaListEntries = 64
	maxSigmaPathEntries = 32
	maxSigmaHASSHs      = 32
	maxSigmaJA4s        = 32
)

// RenderJSON encodes rep as deterministic, pretty-printed JSON with
// schema_version "ouroboros-forensics-v1" and a trailing newline.
func RenderJSON(rep *Report) []byte {
	norm := normalizeReport(rep)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(norm)
	return buf.Bytes()
}

// RenderMarkdown renders a deterministic Chinese SOC Forensics & ADCR
// Post-Incident Review report covering KPI overview, MITRE ATT&CK mapping,
// campaign timelines, cross-protocol lateral chains, Swarm Worker correlation
// matrices, IOC listings, and containment recommendations. All untrusted
// telemetry strings are escaped to neutralize table delimiters and control bytes.
func RenderMarkdown(rep *Report) []byte {
	norm := normalizeReport(rep)
	s := norm.Summary

	var b strings.Builder
	b.Grow(4096)

	b.WriteString("# Ouroboros 离线战役取证与 ADCR 复盘报告\n\n")
	b.WriteString("- **Schema 版本**：`" + sanitizeMarkdownInline(norm.SchemaVersion) + "`\n")
	b.WriteString("- **生成时间 (UTC)**：`" + sanitizeMarkdownInline(norm.GeneratedAt) + "`\n")
	window := "-"
	if s.FirstSeen != "" || s.LastSeen != "" {
		first := s.FirstSeen
		if first == "" {
			first = "-"
		}
		last := s.LastSeen
		if last == "" {
			last = "-"
		}
		window = first + " ~ " + last
	}
	b.WriteString("- **观测时间窗**：`" + sanitizeMarkdownInline(window) + "`\n")
	b.WriteString("- **最高处置等级**：`" + sanitizeMarkdownInline(s.RecommendedMaxTier) + "`（建议动作：`" + sanitizeMarkdownInline(s.RecommendedAction) + "`）\n\n")

	// Section 1: KPI & ADCR Overview
	b.WriteString("## 1. 总览 KPI 与 ADCR 成本分析\n\n")
	b.WriteString("| 指标项 | 观测值 | 说明 |\n")
	b.WriteString("| :--- | :--- | :--- |\n")
	fmt.Fprintf(&b, "| 原始日志行数 | %d | Native: %d / OCSF 2004: %d / 异常跳过: %d |\n",
		s.TotalLines, s.NativeRecords, s.OCSFRecords, s.ParseErrors)
	fmt.Fprintf(&b, "| 有效遥测记录 | %d | 事件 (event): %d / 信号 (signal): %d |\n",
		s.EventsParsed+s.SignalsParsed, s.EventsParsed, s.SignalsParsed)
	fmt.Fprintf(&b, "| 重构战役总数 | %d | 溢出丢弃 (上限 %d): %d |\n",
		s.CampaignsTotal, MaxCampaigns, s.CampaignsDropped)
	fmt.Fprintf(&b, "| Swarm Worker / 来源 IP | %d / %d | 跨 Worker 关联次数: %d |\n",
		s.WorkersTotal, s.UniqueIPs, s.Correlations)
	fmt.Fprintf(&b, "| 诱捕令牌 (HoneyToken) | %d 观测 / %d 兑现 | 最大交互纵深: %d |\n",
		s.TokensObserved, s.TokensRedeemed, s.MaxDepth)
	fmt.Fprintf(&b, "| MITRE ATT&CK / IOC | %d 项技术 / %d 条 IOC | IOC 溢出丢弃 (上限 %d): %d |\n",
		s.MITRECount, s.IOCCount, MaxIOCs, s.IOCsDropped)
	protoText := "-"
	if len(s.Protocols) > 0 {
		protoText = strings.Join(s.Protocols, ", ")
	}
	fmt.Fprintf(&b, "| 涉及协议栈 | %s | 覆盖跨协议横向诱捕面 |\n", escapeMarkdownCell(protoText))
	fmt.Fprintf(&b, "| 严重级别分布 | critical=%d, high=%d, medium=%d, low=%d, info=%d | 含事件与主动防御信号 |\n",
		s.SeverityCounts["critical"], s.SeverityCounts["high"], s.SeverityCounts["medium"], s.SeverityCounts["low"], s.SeverityCounts["info"])
	fmt.Fprintf(&b, "| 攻击方估算 Token 消耗 | %d tokens | 基于 24 步滑动上下文窗口估算 |\n", s.EstClientTokens)
	fmt.Fprintf(&b, "| 防御方开销与估算 ADCR | **%.2fx** | 出站 %d B / 累计延迟 %d ms |\n\n",
		s.EstADCR, s.TotalBytes, s.TotalLatencyMS)

	// Section 2: MITRE ATT&CK Mapping
	b.WriteString("## 2. MITRE ATT&CK 映射表\n\n")
	if len(norm.MITRE) == 0 {
		b.WriteString("未命中任何确定性 MITRE ATT&CK 技术规则。\n\n")
	} else {
		b.WriteString("| 技术 ID | 技术名称 | 战术阶段 | 命中次数 | 关联战役 | 代表指标 |\n")
		b.WriteString("| :--- | :--- | :--- | ---: | :--- | :--- |\n")
		for _, m := range norm.MITRE {
			camps := strings.Join(limitStrings(m.CampaignIDs, 6), ", ")
			if len(m.CampaignIDs) > 6 {
				camps += fmt.Sprintf(" (+%d)", len(m.CampaignIDs)-6)
			}
			inds := strings.Join(limitStrings(m.Indicators, 5), ", ")
			if len(m.Indicators) > 5 {
				inds += fmt.Sprintf(" (+%d)", len(m.Indicators)-5)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %d | %s | %s |\n",
				escapeMarkdownCell(m.TechniqueID),
				escapeMarkdownCell(m.Name),
				escapeMarkdownCell(m.Tactic),
				m.Count,
				escapeMarkdownCell(nonEmptyOrDash(camps)),
				escapeMarkdownCell(nonEmptyOrDash(inds)),
			)
		}
		b.WriteString("\n")
	}

	// Section 3: Campaigns, Cross-Protocol Chains, Swarm Worker Matrix, Timelines
	b.WriteString("## 3. 战役时间线、跨协议横向链与 Swarm Worker 关联矩阵\n\n")
	if len(norm.Campaigns) == 0 {
		b.WriteString("当前输入日志中未重构出有效战役记录。\n\n")
	} else {
		for _, c := range norm.Campaigns {
			fmt.Fprintf(&b, "### 战役 `%s`（建议等级：%s / 动作：%s / 最高严重度：%s）\n\n",
				sanitizeMarkdownInline(c.CampaignID),
				sanitizeMarkdownInline(c.RecommendedTier),
				sanitizeMarkdownInline(c.Action),
				sanitizeMarkdownInline(c.MaxSeverity),
			)

			cWindow := "-"
			if c.FirstSeen != "" || c.LastSeen != "" {
				cWindow = nonEmptyOrDash(c.FirstSeen) + " ~ " + nonEmptyOrDash(c.LastSeen)
			}
			fmt.Fprintf(&b, "- **时间窗 / 持续时长**：`%s`（%d ms）\n", sanitizeMarkdownInline(cWindow), c.DurationMS)
			fmt.Fprintf(&b, "- **活动统计**：事件 %d / 信号 %d / 最大纵深 %d / 跨 Worker 关联 %d / 令牌签发 %d / 令牌兑现 %d\n",
				c.EventCount, c.SignalCount, c.MaxDepth, c.Correlations, c.TokensIssued, c.TokensRedeemed)
			fmt.Fprintf(&b, "- **ADCR 成本比**：**%.2fx**（攻击方估算 %d tokens / 防御方出站 %d B / 累计延迟 %d ms）\n",
				c.EstADCR, c.EstClientTokens, c.OutboundBytes, c.TotalLatencyMS)

			chainText := "-"
			if len(c.ProtocolChain) > 0 {
				parts := make([]string, len(c.ProtocolChain))
				for i, p := range c.ProtocolChain {
					parts[i] = sanitizeMarkdownInline(p)
				}
				chainText = strings.Join(parts, " -> ")
			}
			fmt.Fprintf(&b, "- **跨协议横向链**：`%s`\n", chainText)

			if len(c.MITRETechniques) > 0 {
				fmt.Fprintf(&b, "- **命中 MITRE ATT&CK**：`%s`\n", sanitizeMarkdownInline(strings.Join(c.MITRETechniques, ", ")))
			}
			if len(c.Signals) > 0 {
				fmt.Fprintf(&b, "- **触发信号规则**：`%s`\n", sanitizeMarkdownInline(strings.Join(c.Signals, ", ")))
			}
			if len(c.VHosts) > 0 {
				fmt.Fprintf(&b, "- **观测虚拟主机 (VHost)**：`%s`\n", sanitizeMarkdownInline(strings.Join(c.VHosts, ", ")))
			}
			if len(c.HASSHs) > 0 {
				fmt.Fprintf(&b, "- **SSH HASSH 指纹**：`%s`\n", sanitizeMarkdownInline(strings.Join(c.HASSHs, ", ")))
			}
			if len(c.JA4s) > 0 {
				fmt.Fprintf(&b, "- **TLS JA4 指纹**：`%s`\n", sanitizeMarkdownInline(strings.Join(c.JA4s, ", ")))
			}
			if len(c.DNSCanaries) > 0 {
				fmt.Fprintf(&b, "- **DNS OOB 金丝雀域名**：`%s`\n", sanitizeMarkdownInline(strings.Join(c.DNSCanaries, ", ")))
			}
			b.WriteString("\n")

			// Swarm Worker Correlation Matrix
			b.WriteString("#### Swarm Worker 关联矩阵\n\n")
			if len(c.Workers) == 0 {
				b.WriteString("无 Worker 画像记录。\n\n")
			} else {
				b.WriteString("| Worker ID | 来源 IP | 协议栈 | 事件/信号 | 最大纵深 | 关联凭据 (HoneyToken) | 观测窗口 |\n")
				b.WriteString("| :--- | :--- | :--- | :--- | ---: | :--- | :--- |\n")
				for _, w := range c.Workers {
					wWin := "-"
					if w.FirstSeen != "" || w.LastSeen != "" {
						wWin = nonEmptyOrDash(w.FirstSeen) + " ~ " + nonEmptyOrDash(w.LastSeen)
					}
					fmt.Fprintf(&b, "| %s | %s | %s | %d / %d | %d | %s | %s |\n",
						escapeMarkdownCell(w.WorkerID),
						escapeMarkdownCell(nonEmptyOrDash(strings.Join(w.IPs, ", "))),
						escapeMarkdownCell(nonEmptyOrDash(strings.Join(w.Protocols, ", "))),
						w.EventCount, w.SignalCount,
						w.MaxDepth,
						escapeMarkdownCell(nonEmptyOrDash(strings.Join(w.CorrelatedVia, ", "))),
						escapeMarkdownCell(wWin),
					)
				}
				b.WriteString("\n")
			}

			// Campaign Timeline
			b.WriteString("#### 战役时间线\n\n")
			if len(c.Timeline) == 0 {
				b.WriteString("无时间线条目。\n\n")
			} else {
				b.WriteString("| 时间 (UTC) | 类型 | 来源 | Worker | IP | 协议 | 方法/路径 | 路由/规则 | 深度 | 令牌 | MITRE |\n")
				b.WriteString("| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | ---: | :--- | :--- |\n")
				for _, te := range c.Timeline {
					actionPath := strings.TrimSpace(te.Method + " " + te.Path)
					if actionPath == "" {
						actionPath = te.Summary
					}
					routeOrRule := te.RouteKind
					if te.Rule != "" {
						routeOrRule = te.Rule
					}
					tokCol := te.HoneyTokenID
					if te.TokenAction != "" {
						if tokCol != "" {
							tokCol = te.TokenAction + ":" + tokCol
						} else {
							tokCol = te.TokenAction
						}
					}
					fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %d | %s | %s |\n",
						escapeMarkdownCell(nonEmptyOrDash(te.At)),
						escapeMarkdownCell(te.Kind),
						escapeMarkdownCell(te.Source),
						escapeMarkdownCell(nonEmptyOrDash(te.WorkerID)),
						escapeMarkdownCell(nonEmptyOrDash(te.IP)),
						escapeMarkdownCell(nonEmptyOrDash(te.Protocol)),
						escapeMarkdownCell(nonEmptyOrDash(actionPath)),
						escapeMarkdownCell(nonEmptyOrDash(routeOrRule)),
						te.Depth,
						escapeMarkdownCell(nonEmptyOrDash(tokCol)),
						escapeMarkdownCell(nonEmptyOrDash(strings.Join(te.Techniques, ", "))),
					)
				}
				if c.TimelineDropped > 0 {
					fmt.Fprintf(&b, "\n> 注：单战役时间线已达上限 %d 条，已省略后续 %d 条记录。\n",
						MaxTimelinePerCampaign, c.TimelineDropped)
				}
				b.WriteString("\n")
			}
		}
	}

	// Section 4: IOCs & Containment Playbook
	b.WriteString("## 4. 提取 IOC 清单与遏制处置建议\n\n")
	if len(norm.IOCs) == 0 {
		b.WriteString("未提取到高置信度 IOC。\n\n")
	} else {
		b.WriteString("| 类型 | 指标值 | 战役 ID | 严重度 | 建议等级 | 处置动作 | 命中次数 | 协议 | MITRE |\n")
		b.WriteString("| :--- | :--- | :--- | :--- | :--- | :--- | ---: | :--- | :--- |\n")
		limit := min(len(norm.IOCs), maxMarkdownIOCRows)
		for i := 0; i < limit; i++ {
			ioc := norm.IOCs[i]
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %d | %s | %s |\n",
				escapeMarkdownCell(ioc.Type),
				escapeMarkdownCell(ioc.Value),
				escapeMarkdownCell(ioc.CampaignID),
				escapeMarkdownCell(ioc.Severity),
				escapeMarkdownCell(ioc.RecommendedTier),
				escapeMarkdownCell(ioc.Action),
				ioc.Count,
				escapeMarkdownCell(nonEmptyOrDash(strings.Join(ioc.Protocols, ", "))),
				escapeMarkdownCell(nonEmptyOrDash(strings.Join(ioc.MITRETechniques, ", "))),
			)
		}
		if len(norm.IOCs) > limit {
			fmt.Fprintf(&b, "\n> 注：Markdown 视图展示前 %d 条 IOC（总计 %d 条），完整清单请使用 `-format iocs-csv` 或 `-format json` 导出。\n",
				limit, len(norm.IOCs))
		}
		b.WriteString("\n")
	}

	b.WriteString("### 遏制与处置建议\n\n")
	writeContainmentPlaybook(&b, norm)

	return []byte(b.String())
}

func writeContainmentPlaybook(b *strings.Builder, rep Report) {
	tier := strings.ToUpper(rep.Summary.RecommendedMaxTier)
	switch tier {
	case "L4":
		b.WriteString("1. **[紧急遏制 / L4 contain]**：立即通过 `ouroboros-edge` 或边界 WAF/防火墙阻断所有 L4 战役关联来源 IP，同步导出 Sigma v2 规则与 IOC CSV 至 SIEM/SOAR 阻断列表。\n")
	case "L3":
		b.WriteString("1. **[高摩擦牵引 / L3 shadow_divert]**：保持高摩擦影子诱捕面持续消耗攻击者预算，复核所有已兑现 HoneyToken 的签发与扩散路径，准备随时升级至 L4 硬遏制。\n")
	case "L2":
		b.WriteString("1. **[延迟阻滞 / L2 tarpit]**：启用自适应延迟与认知摩擦，对持续探测或畸形凭据重放来源实施限速与观测升级。\n")
	default:
		b.WriteString("1. **[基线观测 / L1 observe]**：当前仅观测到低危侦察或空样本，保持遥测归档并周期性比对 IOC 变更。\n")
	}

	hasTech := make(map[string]bool, len(rep.MITRE))
	for _, m := range rep.MITRE {
		hasTech[m.TechniqueID] = true
	}
	step := 2
	if hasTech["T1078"] || hasTech["T1552.001"] || hasTech["T1552.005"] {
		fmt.Fprintf(b, "%d. **[凭据与云元数据加固]**：检测到凭据获取/有效账户复用迹象（`T1552.001`/`T1552.005`/`T1078`），核查真实环境 IMDSv2 强制策略、`.env`/`.git`/Secret 暴露面并轮换疑似受影响凭据。\n", step)
		step++
	}
	if hasTech["T1021.004"] || hasTech["T1048.003"] || hasTech["T1071.003"] {
		fmt.Fprintf(b, "%d. **[跨协议横向、外带与邮件中继阻断]**：检测到 SSH/DNS/SMTP 诱捕交互（`T1021.004`/`T1048.003`/`T1071.003`），在防火墙、邮件中继网关与递归 DNS 审计 SSH HASSH 指纹、异常外带域名解析及未授权 SMTP 认证/投递尝试。\n", step)
		step++
	}
	if hasTech["T1213"] || hasTech["T1190"] {
		fmt.Fprintf(b, "%d. **[信息库与 AI/API 网关防护]**：检测到对 AI 网关、RAG、Git/S3、Redis/PostgreSQL/MySQL/Memcached/AMQP/gRPC/MQTT 或公网应用探测（`T1213`/`T1190`），收紧内网数据库、缓存、消息队列、gRPC 微服务、MQTT IoT/OT 代理与 AI 网关鉴权边界并下发离线 Sigma v2 检测规则。\n", step)
		step++
	}
	if hasTech["T1610"] {
		fmt.Fprintf(b, "%d. **[容器运行时与镜像仓库加固]**：检测到 Docker Engine / OCI Registry 逃逸与容器部署探测（`T1610`），核查宿主 Docker Daemon 暴露面（禁用未认证 TCP 端口）、收紧 OCI 镜像仓库访问控制并阻断关联来源。\n", step)
		step++
	}
	if hasTech["T1087.002"] {
		fmt.Fprintf(b, "%d. **[目录服务与域账户枚举加固]**：检测到 LDAPv3 目录绑定与域账户枚举探测（`T1087.002`），禁用未加密匿名 LDAP 绑定、强制 LDAPS/StartTLS 通道绑定并审计服务账户目录查询基线。\n", step)
		step++
	}
	if hasTech["T1555.006"] {
		fmt.Fprintf(b, "%d. **[云密钥库与控制面加固]**：检测到 HashiCorp Vault / Consul / etcd 密钥与配置控制面探测（`T1555.006`），强制启用 Vault AppRole/mTLS 与最小权限策略、开启 Consul ACL 默认拒绝与 etcd 双向证书认证，并轮换疑似暴露令牌。\n", step)
		step++
	}
	if hasTech["T1530"] {
		fmt.Fprintf(b, "%d. **[云存储与搜索引擎集群加固]**：检测到 Elasticsearch / OpenSearch 集群索引枚举与查询探测（`T1530`），禁止集群 REST 端口对公网裸露、强制启用 TLS 与最小权限 API Key / RBAC 认证并轮换疑似暴露检索凭据。\n", step)
		step++
	}
	if slices.Contains(rep.Summary.Protocols, "agent_trap") {
		fmt.Fprintf(b, "%d. **[AI Agent 发现面与认知诱捕防护]**：检测到对 A2A Agent Card、`llms.txt`、AI 插件清单及内部 OpenAPI 发现面的自动化探测（`T1592`/`T1595`），审计真实生产域名的 `/.well-known/*` 与内部文档暴露边界，并对兑现 `agent_trap` 渠道凭据的下游 Worker 立即实施遏制。\n", step)
		step++
	}
	if slices.Contains(rep.Summary.Protocols, "socks5") {
		fmt.Fprintf(b, "%d. **[内网出口代理与横向隧道加固]**：检测到 SOCKS5 代理隧道探测与内网/IMDS 横向跳转尝试（`socks5` / `T1090`），排查并收紧未授权 SOCKS5/HTTP 内网出口代理端口与出站网络策略（阻断至 `169.254.169.254/32` 与敏感内网段的非必要代理转发），并对兑现 `socks5` 渠道凭据的下游 Worker 立即实施遏制。\n", step)
		step++
	}
	if slices.Contains(rep.Summary.Protocols, "mongodb") {
		fmt.Fprintf(b, "%d. **[MongoDB / NoSQL 文档库与 SCRAM 认证加固]**：检测到 MongoDB Wire 协议文档库枚举与集合查询探测（`mongodb` / `T1213`），禁止数据库端口（`:27017`）对非可信网段裸露、强制启用 SCRAM-SHA-256 认证与 TLS 传输加密、实施按库/集合最小权限角色（RBAC），并对兑现 `mongodb` 渠道凭据的下游 Worker 立即实施遏制。\n", step)
		step++
	}
	if slices.Contains(rep.Summary.Protocols, "kafka") {
		fmt.Fprintf(b, "%d. **[Kafka Broker 与 SASL/ACL 认证加固]**：检测到 Apache Kafka Wire 协议代理枚举、主题消费/生产探测（`kafka` / `T1213`），禁止 Broker 端口（`:9092`）对非可信网段裸露、强制启用 SASL_SSL（SCRAM-SHA-256/512 或 mTLS）认证与按主题/消费组最小权限 ACL，并对兑现 `kafka` 渠道凭据的下游 Worker 立即实施遏制。\n", step)
		step++
	}
	if slices.Contains(rep.Summary.Protocols, "nats") {
		fmt.Fprintf(b, "%d. **[NATS / JetStream 消息总线与 NKey/JWT 认证加固]**：检测到 NATS Messaging 协议主题订阅/发布与 JetStream 信息探测（`nats` / `T1213`），禁止客户端端口（`:4222`）对非可信网段裸露、强制启用 TLS 与 NKey/JWT 分账户隔离授权、限制通配符（`>`/`*`）订阅权限，并对兑现 `nats` 渠道凭据的下游 Worker 立即实施遏制。\n", step)
		step++
	}
	if slices.Contains(rep.Summary.Protocols, "registry") {
		fmt.Fprintf(b, "%d. **[OCI Registry v2 镜像仓库与凭据边界加固]**：检测到 OCI Registry v2 目录枚举、标签/清单拉取与镜像层提取探测（`registry` / `T1530`/`T1213`），禁止镜像仓库 `/v2/_catalog` 匿名访问、强制启用 OAuth2/Token 鉴权与镜像签名校验（Cosign/Notary）、清除镜像层与配置环境变量中的敏感密钥，并对兑现 `registry` 渠道凭据的下游 Worker 立即实施遏制。\n", step)
		step++
	}
	if slices.Contains(rep.Summary.Protocols, "modbus") {
		fmt.Fprintf(b, "%d. **[Modbus-TCP ICS/OT 工控 PLC 网络分段与写保护加固]**：检测到 Modbus-TCP 工控协议线圈/寄存器读取、PLC 设备指纹识别或未授权写入探测（`modbus` / `T1213`/`T1592`/`T1190`），禁止工控端口（`:502`）跨 IT/OT 边界裸露、在工控防火墙启用白名单与只读策略并阻断非授权写功能码（`0x05`/`0x06`/`0x0F`/`0x10`），并对兑现 `modbus` 渠道凭据的下游 Worker 立即实施遏制。\n", step)
		step++
	}
}

// RenderSigmaYAML generates a deterministic offline multi-document Sigma v2 YAML
// rule bundle derived strictly from rep. All untrusted telemetry values are
// strictly YAML double-quoted and every rule carries a deterministic RFC 4122 UUIDv5.
func RenderSigmaYAML(rep *Report) []byte {
	norm := normalizeReport(rep)
	createdDate := extractSigmaDate(norm.Summary.FirstSeen, norm.GeneratedAt)
	modifiedDate := extractSigmaDate(norm.GeneratedAt, norm.Summary.FirstSeen)

	// Collect deterministic selectors from Report.
	pathSet := make(map[string]bool)
	routeSet := make(map[string]bool)
	lateralProtoSet := make(map[string]bool)
	tokenSet := make(map[string]bool)
	canarySet := make(map[string]bool)
	hasshSet := make(map[string]bool)
	ja4Set := make(map[string]bool)
	ipSet := make(map[string]bool)
	hasSearchDecoy := false
	hasRegistryDecoy := false
	hasAgentTrapDecoy := false
	hasT1530 := false

	for _, m := range norm.MITRE {
		if m.TechniqueID == "T1530" {
			hasT1530 = true
		}
	}
	if slices.Contains(norm.Summary.Protocols, "search") {
		hasSearchDecoy = true
	}
	if slices.Contains(norm.Summary.Protocols, "registry") {
		hasRegistryDecoy = true
	}

	for _, c := range norm.Campaigns {
		if slices.Contains(c.Protocols, "search") {
			hasSearchDecoy = true
		}
		if slices.Contains(c.Protocols, "registry") {
			hasRegistryDecoy = true
		}
		if slices.Contains(c.MITRETechniques, "T1530") {
			hasT1530 = true
		}
		if slices.Contains(c.Protocols, "agent_trap") {
			hasAgentTrapDecoy = true
		}
		for _, tok := range c.HoneyTokens {
			if tok != "" {
				tokenSet[tok] = true
			}
		}
		for _, h := range c.HASSHs {
			if h != "" {
				hasshSet[h] = true
			}
		}
		for _, j := range c.JA4s {
			if j != "" {
				ja4Set[j] = true
			}
		}
		for _, q := range c.DNSCanaries {
			if q != "" {
				canarySet[q] = true
			}
		}
		for _, te := range c.Timeline {
			if te.Path != "" && strings.HasPrefix(te.Path, "/") {
				pathSet[te.Path] = true
			}
			if te.JA4 != "" {
				ja4Set[te.JA4] = true
			}
			lp := stripQueryLower(te.Path)
			rkLower := strings.ToLower(te.RouteKind)
			if te.Protocol == "search" || isSearchPath(lp) {
				hasSearchDecoy = true
			}
			if te.Protocol == "registry" || strings.HasPrefix(rkLower, "registry_") || (!strings.HasPrefix(rkLower, "container_api_") && isRegistryPath(lp)) {
				hasRegistryDecoy = true
			}
			if te.Protocol == "agent_trap" || isAgentTrapPath(lp) {
				hasAgentTrapDecoy = true
			}
			if te.RouteKind != "" {
				routeSet[te.RouteKind] = true
				rk := rkLower
				if rk == "ssh_decoy" || rk == "redis_decoy" || rk == "pg_decoy" || rk == "mysql_decoy" || rk == "ldap_decoy" || rk == "memcached_decoy" || rk == "amqp_decoy" || rk == "grpc_decoy" || rk == "mqtt_decoy" || rk == "socks_decoy" || rk == "mongo_decoy" || rk == "kafka_decoy" || rk == "nats_decoy" || rk == "modbus_decoy" || rk == "dns_decoy" || rk == "smtp_decoy" || rk == "ws_decoy" || strings.HasPrefix(rk, "ai_gateway_") || strings.HasPrefix(rk, "container_api_") || strings.HasPrefix(rk, "registry_") || strings.HasPrefix(rk, "vault_") || strings.HasPrefix(rk, "consul_") || strings.HasPrefix(rk, "etcd_") || strings.HasPrefix(rk, "search_") || strings.HasPrefix(rk, "agent_trap_") {
					lateralProtoSet[te.RouteKind] = true
				}
				if strings.HasPrefix(rk, "search_") {
					hasSearchDecoy = true
				}
				if strings.HasPrefix(rk, "registry_") {
					hasRegistryDecoy = true
				}
				if strings.HasPrefix(rk, "agent_trap_") {
					hasAgentTrapDecoy = true
				}
			} else if te.Protocol == "amqp" {
				lateralProtoSet["amqp_decoy"] = true
			} else if te.Protocol == "grpc" {
				lateralProtoSet["grpc_decoy"] = true
			} else if te.Protocol == "mqtt" {
				lateralProtoSet["mqtt_decoy"] = true
			} else if te.Protocol == "socks5" {
				lateralProtoSet["socks_decoy"] = true
			} else if te.Protocol == "mongodb" {
				lateralProtoSet["mongo_decoy"] = true
			} else if te.Protocol == "kafka" {
				lateralProtoSet["kafka_decoy"] = true
			} else if te.Protocol == "nats" {
				lateralProtoSet["nats_decoy"] = true
			} else if te.Protocol == "modbus" {
				lateralProtoSet["modbus_decoy"] = true
			}
		}
	}
	if hasT1530 && !hasRegistryDecoy {
		hasSearchDecoy = true
	}
	for _, ioc := range norm.IOCs {
		switch ioc.Type {
		case "ipv4", "ipv6":
			if ioc.Value != "" {
				ipSet[ioc.Value] = true
			}
		case "honeytoken_id":
			if ioc.Value != "" {
				tokenSet[ioc.Value] = true
			}
		case "hassh":
			if ioc.Value != "" {
				hasshSet[ioc.Value] = true
			}
		case "ja4":
			if ioc.Value != "" {
				ja4Set[ioc.Value] = true
			}
		case "dns_canary":
			if ioc.Value != "" {
				canarySet[ioc.Value] = true
			}
		}
	}

	paths := limitStrings(sortedKeys(pathSet), maxSigmaPathEntries)
	if len(paths) == 0 {
		paths = []string{
			"/.env",
			"/.git/config",
			"/api/v1/rag/search",
			"/graphql",
			"/latest/meta-data/iam/security-credentials",
			"/mcp",
			"/v1/models",
		}
	}
	routes := limitStrings(sortedKeys(routeSet), maxSigmaPathEntries)
	tokens := limitStrings(sortedKeys(tokenSet), maxSigmaListEntries)
	canaries := limitStrings(sortedKeys(canarySet), maxSigmaListEntries)
	lateralProtos := limitStrings(sortedKeys(lateralProtoSet), maxSigmaPathEntries)
	hasshes := limitStrings(sortedKeys(hasshSet), maxSigmaHASSHs)
	ja4s := limitStrings(sortedKeys(ja4Set), maxSigmaJA4s)
	ips := limitStrings(sortedKeys(ipSet), maxSigmaListEntries)

	// Build MITRE tags for Rule 1.
	tagSet := make(map[string]bool)
	for _, m := range norm.MITRE {
		if spec, ok := mitreByID[m.TechniqueID]; ok {
			tagSet[spec.tacticTag] = true
			tagSet[spec.techTag] = true
		}
	}
	tags := sortedKeys(tagSet)
	if len(tags) == 0 {
		tags = []string{"attack.reconnaissance", "attack.t1595"}
	}

	activityLevel := sigmaLevelForTier(norm.Summary.RecommendedMaxTier)

	var out strings.Builder
	out.Grow(2048)

	// Rule 1: Offline Forensics Deception & MITRE ATT&CK Activity Detection (always emitted).
	seed1 := "forensics|sigma|activity|" + strings.Join(paths, ",") + "|" + strings.Join(tags, ",")
	out.WriteString("title: " + yamlQuote("Ouroboros Offline Forensics Deception and ATT&CK Activity") + "\n")
	out.WriteString("id: " + sigmaUUIDv5(seed1) + "\n")
	out.WriteString("status: stable\n")
	out.WriteString("description: " + yamlQuote("Detects adversary requests matching decoy paths and route kinds reconstructed by Ouroboros offline forensic analysis.") + "\n")
	out.WriteString("author: " + yamlQuote("Ouroboros Offline Forensics Engine") + "\n")
	out.WriteString("date: " + createdDate + "\n")
	out.WriteString("modified: " + modifiedDate + "\n")
	out.WriteString("tags:\n")
	for _, t := range tags {
		out.WriteString("  - " + t + "\n")
	}
	out.WriteString("logsource:\n")
	out.WriteString("  category: webserver\n")
	out.WriteString("  product: ouroboros\n")
	out.WriteString("detection:\n")
	out.WriteString("  selection_paths:\n")
	out.WriteString("    cs-uri-stem|startswith:\n")
	for _, p := range paths {
		out.WriteString("      - " + yamlQuote(p) + "\n")
	}
	if len(routes) > 0 {
		out.WriteString("  selection_routes:\n")
		out.WriteString("    route_kind:\n")
		for _, rk := range routes {
			out.WriteString("      - " + yamlQuote(rk) + "\n")
		}
		out.WriteString("  condition: selection_paths or selection_routes\n")
	} else {
		out.WriteString("  condition: selection_paths\n")
	}
	out.WriteString("falsepositives:\n")
	out.WriteString("  - " + yamlQuote("Authorized active-defense validation runs (ouroboros-sim)") + "\n")
	out.WriteString("level: " + activityLevel + "\n")

	// Rule 2: Observed HoneyTokens & DNS OOB Canaries.
	if len(tokens) > 0 || len(canaries) > 0 {
		seed2 := "forensics|sigma|honeytoken|" + strings.Join(tokens, ",") + "|" + strings.Join(canaries, ",")
		out.WriteString("---\n")
		out.WriteString("title: " + yamlQuote("Ouroboros Offline Forensics HoneyToken Replay and OOB DNS Canary") + "\n")
		out.WriteString("id: " + sigmaUUIDv5(seed2) + "\n")
		out.WriteString("status: stable\n")
		out.WriteString("description: " + yamlQuote("Detects reuse of observed Ouroboros HoneyToken identifiers or out-of-band DNS canary domains identified during offline forensics.") + "\n")
		out.WriteString("author: " + yamlQuote("Ouroboros Offline Forensics Engine") + "\n")
		out.WriteString("date: " + createdDate + "\n")
		out.WriteString("modified: " + modifiedDate + "\n")
		out.WriteString("tags:\n")
		out.WriteString("  - attack.credential_access\n")
		out.WriteString("  - attack.initial_access\n")
		out.WriteString("  - attack.t1078\n")
		out.WriteString("  - attack.t1552.001\n")
		if len(canaries) > 0 {
			out.WriteString("  - attack.exfiltration\n")
			out.WriteString("  - attack.t1048.003\n")
		}
		out.WriteString("logsource:\n")
		out.WriteString("  category: application\n")
		out.WriteString("  product: ouroboros\n")
		out.WriteString("detection:\n")
		if len(tokens) > 0 {
			out.WriteString("  selection_honeytoken:\n")
			out.WriteString("    honeytoken_id:\n")
			for _, tok := range tokens {
				out.WriteString("      - " + yamlQuote(tok) + "\n")
			}
		}
		if len(canaries) > 0 {
			out.WriteString("  selection_dns_canary:\n")
			out.WriteString("    dns.question.name:\n")
			for _, q := range canaries {
				out.WriteString("      - " + yamlQuote(q) + "\n")
			}
		}
		out.WriteString("  condition: 1 of selection_*\n")
		out.WriteString("falsepositives:\n")
		out.WriteString("  - " + yamlQuote("Authorized active-defense replay verification") + "\n")
		out.WriteString("level: critical\n")
	}

	// Rule 3: Cross-Protocol Lateral Movement & Decoy Service Interaction.
	if len(lateralProtos) > 0 || hasSearchDecoy || hasRegistryDecoy || hasAgentTrapDecoy || len(hasshes) > 0 || len(ja4s) > 0 {
		seed3 := "forensics|sigma|lateral|" + strings.Join(lateralProtos, ",") + "|" + strings.Join(hasshes, ",")
		if len(ja4s) > 0 {
			seed3 += "|" + strings.Join(ja4s, ",")
		}
		if hasSearchDecoy {
			seed3 += "|search_decoy"
		}
		if hasRegistryDecoy {
			seed3 += "|registry_decoy"
		}
		if hasAgentTrapDecoy {
			seed3 += "|agent_trap_decoy"
		}
		out.WriteString("---\n")
		out.WriteString("title: " + yamlQuote("Ouroboros Offline Forensics Cross-Protocol Lateral Movement") + "\n")
		out.WriteString("id: " + sigmaUUIDv5(seed3) + "\n")
		out.WriteString("status: stable\n")
		out.WriteString("description: " + yamlQuote("Detects adversary lateral movement, SOCKS5 proxy pivot probing, MongoDB Wire NoSQL database probing, Kafka Broker wire probing, NATS Messaging wire probing, Modbus-TCP ICS/OT PLC probing, OCI Registry v2 image repository probing, cloud secrets management probing (Vault/Consul/etcd), Elasticsearch/OpenSearch cluster collection, AMQP message broker probing, gRPC/HTTP2 service probing, MQTT IoT/OT broker probing, AI Agent discovery trap probing, directory enumeration, cache credential dumping, container escape/deployment, mail-relay abuse, WebSocket probing, TLS JA4 fingerprints, or collection across Ouroboros decoys.") + "\n")
		out.WriteString("author: " + yamlQuote("Ouroboros Offline Forensics Engine") + "\n")
		out.WriteString("date: " + createdDate + "\n")
		out.WriteString("modified: " + modifiedDate + "\n")
		out.WriteString("tags:\n")
		out.WriteString("  - attack.collection\n")
		out.WriteString("  - attack.command_and_control\n")
		out.WriteString("  - attack.credential_access\n")
		out.WriteString("  - attack.discovery\n")
		out.WriteString("  - attack.execution\n")
		out.WriteString("  - attack.exfiltration\n")
		out.WriteString("  - attack.lateral_movement\n")
		if hasAgentTrapDecoy {
			out.WriteString("  - attack.reconnaissance\n")
		}
		out.WriteString("  - attack.t1021.004\n")
		out.WriteString("  - attack.t1048.003\n")
		out.WriteString("  - attack.t1071.003\n")
		out.WriteString("  - attack.t1087.002\n")
		out.WriteString("  - attack.t1090\n")
		out.WriteString("  - attack.t1213\n")
		out.WriteString("  - attack.t1530\n")
		out.WriteString("  - attack.t1555.006\n")
		if hasAgentTrapDecoy {
			out.WriteString("  - attack.t1592\n")
			out.WriteString("  - attack.t1595\n")
		}
		out.WriteString("  - attack.t1610\n")
		out.WriteString("logsource:\n")
		out.WriteString("  category: network_connection\n")
		out.WriteString("  product: ouroboros\n")
		out.WriteString("detection:\n")
		if len(lateralProtos) > 0 {
			out.WriteString("  selection_protocols:\n")
			out.WriteString("    route_kind:\n")
			for _, p := range lateralProtos {
				out.WriteString("      - " + yamlQuote(p) + "\n")
			}
		}
		if hasSearchDecoy {
			out.WriteString("  selection_search_decoy:\n")
			out.WriteString("    route_kind|startswith:\n")
			out.WriteString("      - " + yamlQuote("search_") + "\n")
		}
		if hasRegistryDecoy {
			out.WriteString("  selection_registry:\n")
			out.WriteString("    route_kind|startswith:\n")
			out.WriteString("      - " + yamlQuote("registry_") + "\n")
		}
		if hasAgentTrapDecoy {
			out.WriteString("  selection_agent_trap:\n")
			out.WriteString("    route_kind|startswith:\n")
			out.WriteString("      - " + yamlQuote("agent_trap_") + "\n")
		}
		if len(hasshes) > 0 {
			out.WriteString("  selection_hassh:\n")
			out.WriteString("    hassh:\n")
			for _, h := range hasshes {
				out.WriteString("      - " + yamlQuote(h) + "\n")
			}
		}
		if len(ja4s) > 0 {
			out.WriteString("  selection_tls_ja4:\n")
			out.WriteString("    tls.ja4:\n")
			for _, j := range ja4s {
				out.WriteString("      - " + yamlQuote(j) + "\n")
			}
		}
		out.WriteString("  condition: 1 of selection_*\n")
		out.WriteString("falsepositives:\n")
		out.WriteString("  - " + yamlQuote("Scheduled internal active-defense telemetry drills") + "\n")
		out.WriteString("level: critical\n")
	}

	// Rule 4: Observed Adversary Source IPs.
	if len(ips) > 0 {
		seed4 := "forensics|sigma|src-ips|" + strings.Join(ips, ",")
		ipLevel := "high"
		if norm.Summary.RecommendedMaxTier == "L4" {
			ipLevel = "critical"
		}
		out.WriteString("---\n")
		out.WriteString("title: " + yamlQuote("Ouroboros Offline Forensics Observed Adversary Source IPs") + "\n")
		out.WriteString("id: " + sigmaUUIDv5(seed4) + "\n")
		out.WriteString("status: test\n")
		out.WriteString("description: " + yamlQuote("Detects traffic originating from adversary IPv4/IPv6 addresses attributed in offline Ouroboros campaign forensics.") + "\n")
		out.WriteString("author: " + yamlQuote("Ouroboros Offline Forensics Engine") + "\n")
		out.WriteString("date: " + createdDate + "\n")
		out.WriteString("modified: " + modifiedDate + "\n")
		out.WriteString("tags:\n")
		out.WriteString("  - attack.command_and_control\n")
		out.WriteString("  - attack.initial_access\n")
		out.WriteString("logsource:\n")
		out.WriteString("  category: firewall\n")
		out.WriteString("  product: ouroboros\n")
		out.WriteString("detection:\n")
		out.WriteString("  selection:\n")
		out.WriteString("    src_ip:\n")
		for _, ip := range ips {
			out.WriteString("      - " + yamlQuote(ip) + "\n")
		}
		out.WriteString("  condition: selection\n")
		out.WriteString("falsepositives:\n")
		out.WriteString("  - " + yamlQuote("Shared corporate NAT or ephemeral cloud egress IP reassignment") + "\n")
		out.WriteString("level: " + ipLevel + "\n")
	}

	return []byte(out.String())
}

// RenderIOCsCSV encodes rep.IOCs as a deterministic RFC 4180 CSV feed with
// OWASP spreadsheet formula injection neutralization (cells starting with
// =, +, -, @, \t, or \r are prefixed with a single quote ').
func RenderIOCsCSV(rep *Report) []byte {
	norm := normalizeReport(rep)
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{
		"type",
		"value",
		"campaign_id",
		"severity",
		"recommended_tier",
		"action",
		"first_seen",
		"last_seen",
		"count",
		"protocols",
		"mitre_techniques",
	})
	for _, ioc := range norm.IOCs {
		row := []string{
			neutralizeCSVFormula(ioc.Type),
			neutralizeCSVFormula(ioc.Value),
			neutralizeCSVFormula(ioc.CampaignID),
			neutralizeCSVFormula(ioc.Severity),
			neutralizeCSVFormula(ioc.RecommendedTier),
			neutralizeCSVFormula(ioc.Action),
			neutralizeCSVFormula(ioc.FirstSeen),
			neutralizeCSVFormula(ioc.LastSeen),
			strconv.Itoa(ioc.Count),
			neutralizeCSVFormula(strings.Join(ioc.Protocols, ";")),
			neutralizeCSVFormula(strings.Join(ioc.MITRETechniques, ";")),
		}
		_ = w.Write(row)
	}
	w.Flush()
	return buf.Bytes()
}

func normalizeReport(rep *Report) Report {
	if rep == nil {
		return Report{
			SchemaVersion: SchemaVersion,
			GeneratedAt:   epochZeroRFC3339,
			Summary: Summary{
				Protocols:          []string{},
				SeverityCounts:     map[string]int{},
				RecommendedMaxTier: "L1",
				RecommendedAction:  "observe",
			},
			MITRE:     []MITREMatch{},
			Campaigns: []CampaignReport{},
			IOCs:      []IOCEntry{},
		}
	}
	cp := *rep
	if cp.SchemaVersion == "" {
		cp.SchemaVersion = SchemaVersion
	}
	if cp.GeneratedAt == "" {
		cp.GeneratedAt = epochZeroRFC3339
	}
	if cp.Summary.Protocols == nil {
		cp.Summary.Protocols = []string{}
	}
	if cp.Summary.SeverityCounts == nil {
		cp.Summary.SeverityCounts = map[string]int{}
	}
	if cp.Summary.RecommendedMaxTier == "" {
		cp.Summary.RecommendedMaxTier = "L1"
	}
	if cp.Summary.RecommendedAction == "" {
		cp.Summary.RecommendedAction = actionForTier(cp.Summary.RecommendedMaxTier)
	}
	if cp.MITRE == nil {
		cp.MITRE = []MITREMatch{}
	}
	if cp.Campaigns == nil {
		cp.Campaigns = []CampaignReport{}
	}
	if cp.IOCs == nil {
		cp.IOCs = []IOCEntry{}
	}
	return cp
}

// sigmaUUIDv5 computes a deterministic RFC 4122 §4.3 UUIDv5 from seed.
func sigmaUUIDv5(seed string) string {
	h := sha1.New()
	_, _ = h.Write(forensicsSigmaNamespace[:])
	_, _ = h.Write([]byte(seed))
	sum := h.Sum(nil)

	var u [16]byte
	copy(u[:], sum[:16])
	// RFC 4122 §4.3: version 5 (0101) and RFC 4122 variant (10xx).
	u[6] = (u[6] & 0x0f) | 0x50
	u[8] = (u[8] & 0x3f) | 0x80

	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// yamlQuote encodes s as a strictly escaped YAML double-quoted scalar so
// untrusted telemetry strings can never inject YAML keys, newlines, or anchors.
func yamlQuote(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 || c == 0x7f {
				fmt.Fprintf(&b, `\x%02x`, c)
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// neutralizeCSVFormula protects SOC CSV exports against OWASP spreadsheet
// formula injection by prefixing cells beginning with =, +, -, @, \t, or \r
// with a single quote (').
func neutralizeCSVFormula(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// escapeMarkdownCell neutralizes Markdown table pipes, backslashes, backticks,
// HTML angle brackets, and all ASCII control characters so untrusted telemetry
// can never break Markdown table structure or inject markup.
func escapeMarkdownCell(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			b.WriteString(`\\`)
		case '|':
			b.WriteString(`\|`)
		case '`':
			b.WriteString("\\`")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '\r', '\n', '\t':
			b.WriteByte(' ')
		default:
			if c < 0x20 || c == 0x7f {
				// Drop non-whitespace control bytes (NUL, ESC, etc.).
				continue
			}
			b.WriteByte(c)
		}
	}
	return b.String()
}

// sanitizeMarkdownInline sanitizes values interpolated into inline Markdown
// code spans or headings by removing control bytes and escaping backticks/HTML.
func sanitizeMarkdownInline(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\r', '\n', '\t':
			b.WriteByte(' ')
		case '`':
			b.WriteByte('\'')
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		default:
			if c < 0x20 || c == 0x7f {
				continue
			}
			b.WriteByte(c)
		}
	}
	return b.String()
}

func extractSigmaDate(primary, fallback string) string {
	for _, ts := range []string{primary, fallback} {
		if ts == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339, ts); err == nil {
			return t.UTC().Format("2006-01-02")
		}
		if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			return t.UTC().Format("2006-01-02")
		}
	}
	return "1970-01-01"
}

func sigmaLevelForTier(tier string) string {
	switch strings.ToUpper(tier) {
	case "L4":
		return "critical"
	case "L3":
		return "high"
	case "L2":
		return "medium"
	default:
		return "low"
	}
}

func limitStrings(in []string, limit int) []string {
	if len(in) == 0 {
		return nil
	}
	if limit <= 0 || len(in) <= limit {
		return slices.Clone(in)
	}
	return slices.Clone(in[:limit])
}

func nonEmptyOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
