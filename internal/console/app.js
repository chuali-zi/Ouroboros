"use strict";
(() => {
const by = id => document.getElementById(id);
const init = JSON.parse(by("seed").textContent);
const sample = init.example;
const offline = !init.target;
const num = n => new Intl.NumberFormat("zh-CN").format(n || 0);
const bytes = n => n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KiB" : (n / 1048576).toFixed(1) + " MiB";
const stamp = s => new Date(s).toISOString().slice(11, 19);
const esc = x => String(x ?? "").replace(/[&<>"']/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]));
const icon = k => '<svg class="icon" aria-hidden="true"><use href="#' + k + '"/></svg>';
const pad = n => String(n).padStart(2, "0");

const stateNames = {active:"活跃", expired:"已过期", evicted:"已淘汰"};
const sevLabels = {low:"低", medium:"中", high:"高", critical:"严重"};
const ruleDefs = {
 multi_worker_correlation: {title:"跨 Worker 关联", sev:"critical", note:"无 Cookie 跨源兑现同一战役凭据"},
 deep_loop_engaged:        {title:"深层循环陷入",   sev:"critical", note:"突破深度阈值或触发循环滚动"},
 stateful_chain_pivot:     {title:"因果链推进",     sev:"high",     note:"换权/轮换/校验成功推进状态机"},
 honeytoken_redeemed:      {title:"诱饵凭据兑现",   sev:"medium",   note:"请求携带有效 HMAC 签名诱饵凭据"},
 exploit_probe_captured:   {title:"异常探测捕获",   sev:"medium",   note:"兜底探测、编码异常或伪造凭据"},
 honeytoken_issued:        {title:"诱饵凭据签发",   sev:"low",      note:"向诱饵或接口返回新签发凭据"},
 recon_lure_hit:           {title:"侦察诱饵命中",   sev:"low",      note:"访问 /.env、/robots.txt 等公开诱饵"}
};

let key = "", mode = offline ? "demo" : "live", tab = "overview", selected = "", page = 0, signalPage = 0;
let timer = 0, frame = sample.frames.length - 1, etag = "", live = null;
let data = sample.frames[frame];
const pageSize = 10;

by("version").textContent = init.build;
by("modes").hidden = offline;
by("launch").hidden = offline;
by("exportEvidence").hidden = offline;
by("exportSARIF").hidden = offline;
by("exportNavigator").hidden = offline;
by("openMitigations").hidden = offline;
by("exportStix").hidden = offline;
by("exportSigma").hidden = offline;
by("exportIOCJson").hidden = offline;
by("exportIOCCsv").hidden = offline;
by("openTaxii").hidden = offline;
by("openMetrics").hidden = offline;
if (!offline) {
 by("launch").href = init.target;
 const hash = new URLSearchParams(location.hash.slice(1));
 key = hash.get("key") || "";
 if (location.hash) history.replaceState(null, "", location.pathname);
}

function connect(text, color = "") {
 by("connection").textContent = text;
 by("connection").parentElement.className = "connection " + color;
}
function notice(text) {
 by("notice").hidden = !text;
 by("notice").textContent = text;
}
function blank(title, body) {
 return '<div class="blank"><b>' + esc(title) + '</b>' + esc(body) + '</div>';
}

function summary() {
 const t = data.total;
 const active = data.active.length;
 const tiles = [
  ["nodes", "活跃战役 / Workers", active + " / " + t.workers, "累计战役 " + num(t.campaigns) + " · 请求 " + num(t.requests)],
  ["shield", "跨 Worker 关联", t.correlations, "凭据兑现 " + num(t.tokens_redeemed) + " · 签发 " + num(t.tokens_issued)],
  ["curve", "最大因果深度", t.max_depth_seen, "链推进 " + num(t.pivots) + " · 深层告警 " + num(t.deep_loops) + " · 滚动 " + num(t.cycles) + " 轮"],
  ["pulse", "异常探测与状态变更", t.probes + t.mutations, "探测 " + num(t.probes) + " · 状态写回 " + num(t.mutations) + " · 诱饵命中 " + num(t.lure_hits)]
 ];
 by("stats").innerHTML = tiles.map(([k, name, val, hint]) =>
  '<section class="stat"><div class="row">' + name + icon(k) + '</div><strong>' + esc(typeof val === "number" ? num(val) : val) + '</strong><small>' + esc(hint) + '</small></section>'
 ).join("");

 const sshProbes = t.ssh_probes || 0;
 const redisProbes = t.redis_probes || 0;
 const pgProbes = t.pg_probes || 0;
 const mysqlProbes = t.mysql_probes || 0;
 const ldapProbes = t.ldap_probes || 0;
 const memcachedProbes = t.memcached_probes || 0;
 const amqpProbes = t.amqp_probes || 0;
 const searchProbes = t.search_probes || 0;
 const grpcProbes = t.grpc_probes || 0;
 const mqttProbes = t.mqtt_probes || 0;
 const agentTrapProbes = t.agent_trap_probes || 0;
 const socksProbes = t.socks_probes || 0;
 const mongoProbes = t.mongo_probes || 0;
 const kafkaProbes = t.kafka_probes || 0;
 const natsProbes = t.nats_probes || 0;
 const modbusProbes = t.modbus_probes || 0;
 const dnsProbes = t.dns_probes || 0;
 const smtpProbes = t.smtp_probes || 0;
 const aiGatewayProbes = t.ai_gateway_probes || 0;
 const containerAPIProbes = t.container_api_probes || 0;
 const registryProbes = t.registry_probes || 0;
 const vaultProbes = t.vault_probes || 0;
 const consulProbes = t.consul_probes || 0;
 const etcdProbes = t.etcd_probes || 0;
 const secretsPlaneProbes = vaultProbes + consulProbes + etcdProbes;
 const wsSessions = t.websocket_sessions || 0;
 const tlsFingerprints = t.tls_fingerprints || 0;
 const frictionInflated = t.friction_tokens_inflated || 0;
 const fedIngested = t.fed_verdicts_ingested || 0;
 const fedActive = t.fed_verdicts_active || 0;
 const httpProbes = Math.max(0, (t.requests || 0) - sshProbes - redisProbes - pgProbes - mysqlProbes - ldapProbes - memcachedProbes - amqpProbes - searchProbes - grpcProbes - mqttProbes - agentTrapProbes - socksProbes - mongoProbes - kafkaProbes - natsProbes - modbusProbes - dnsProbes - smtpProbes - aiGatewayProbes - containerAPIProbes - registryProbes - secretsPlaneProbes - wsSessions);
 let adcrSum = 0;
 for (const c of (data.active || [])) {
  const v = Number(c.meter?.est_adcr || 0);
  if (Number.isFinite(v) && v > 0) adcrSum += v;
 }
 const avgADCR = active > 0 ? (adcrSum / active) : 0;
 const protoCards = [
  ["HTTP / Labyrinth", num(httpProbes), "REST · MCP · GraphQL · Git/S3 迷宫", ""],
  ["云密钥面 (Vault/Consul/etcd)", num(secretsPlaneProbes), "Vault " + num(vaultProbes) + " · Consul " + num(consulProbes) + " · etcd " + num(etcdProbes), ""],
  ["Search / ES 集群诱饵", num(searchProbes), "Elasticsearch / OpenSearch · ChannelSearch", ""],
  ["Docker / OCI 容器 API", num(containerAPIProbes), "容器逃逸诱捕 · Docker Engine · ChannelContainerAPI", ""],
  ["OCI 镜像仓库 v2 诱饵", num(registryProbes), "Manifest/Blob SHA-256 自洽 · .tar.gz · ChannelRegistry", ""],
  ["WebSocket 双向诱饵", num(wsSessions), "RFC 6455 握手 · ChannelWebSocket 诱捕", ""],
  ["TLS JA4 指纹", num(tlsFingerprints), "ClientHello 零阻塞被动指纹识别", ""],
  ["AI Gateway / RAG", num(aiGatewayProbes), "认知摩擦膨胀 " + num(frictionInflated) + " tok", ""],
  ["AI Agent 认知陷阱", num(agentTrapProbes), "A2A Agent Card · llms.txt · ChannelAgentTrap", ""],
  ["SSH / HASSH 诱饵", num(sshProbes), "RFC 4253 Banner 与算法指纹", ""],
  ["Redis RESP2/RESP3", num(redisProbes), "AUTH 验签与敏感键诱捕", ""],
  ["PostgreSQL v3.0", num(pgProbes), "线缆握手与敏感表诱捕", ""],
  ["MySQL v10 诱饵", num(mysqlProbes), "协议握手 · 敏感表诱捕 · ChannelMySQL", ""],
  ["LDAPv3 目录诱饵", num(ldapProbes), "RFC 4511 BER · RootDSE · ChannelLDAP", ""],
  ["Memcached 缓存诱饵", num(memcachedProbes), "ASCII stats/get/set · ChannelMemcached", ""],
  ["AMQP / RabbitMQ 诱饵", num(amqpProbes), "AMQP 0-9-1 队列诱捕 · ChannelAMQP", ""],
  ["gRPC / HTTP/2 诱饵", num(grpcProbes), "h2c 反射/健康/RPC 诱捕 · ChannelGRPC", ""],
  ["MQTT 3.1.1 IoT 诱饵", num(mqttProbes), "IoT/OT Broker 线缆诱捕 · ChannelMQTT", ""],
  ["SOCKS5 内网代理诱饵", num(socksProbes), "RFC 1928/1929 出口代理诱捕 · ChannelSOCKS", ""],
  ["MongoDB 线缆诱饵", num(mongoProbes), "OP_MSG/OP_QUERY 文档库诱捕 · ChannelMongo", ""],
  ["Kafka Broker 线缆诱饵", num(kafkaProbes), "RecordBatch v2 · SASL/Fetch/Produce · ChannelKafka", ""],
  ["NATS 消息总线诱饵", num(natsProbes), "JetStream · SUB/PUB/HPUB 零扇出 · ChannelNATS", ""],
  ["Modbus-TCP 工控诱饵", num(modbusProbes), "ICS/OT PLC 线圈/寄存器/设备指纹 · ChannelModbus", ""],
  ["DNS OOB Canary", num(dnsProbes), "RFC 1035 UDP 外带金丝雀", ""],
  ["SMTP / ESMTP 中继", num(smtpProbes), "AUTH 验签 · VRFY 投毒 · DATA 黑洞", ""],
  ["联邦裁决同步", num(fedActive) + " 活跃", "累计同步 " + num(fedIngested) + " 条 · 跨节点免疫", " fed"],
  ["活跃战役平均 ADCR", avgADCR.toFixed(2) + "x", active > 0 ? ("活跃 " + num(active) + " 场战役成本不对称比") : "暂无活跃战役", " adcr"]
 ];
 by("protoStrip").innerHTML = protoCards.map(([label, val, hint, cls]) =>
  '<section class="protoCard' + cls + '"><div class="row">' + esc(label) + '</div><strong>' + esc(val) + '</strong><small>' + esc(hint) + '</small></section>'
 ).join("");
}

function campaigns() {
 const all = [...data.active, ...data.recent];
 const q = by("lookup").value.toLowerCase().trim();
 const matches = all.filter(c => {
  if (!q) return true;
  if (c.id.toLowerCase().includes(q)) return true;
  return (c.workers || []).some(w => w.ip.toLowerCase().includes(q) || w.id.toLowerCase().includes(q));
 });
 if (!matches.some(c => c.id === selected)) selected = matches[0]?.id || "";
 by("campCount").textContent = matches.length + " / " + all.length;
 const list = by("list"), last = list.scrollTop;
 list.innerHTML = matches.map(c =>
  '<button class="session" data-id="' + esc(c.id) + '" aria-pressed="' + (selected === c.id) + '">' +
  '<span class="row"><span class="ident">' + esc(c.id) + '</span><span class="status ' + esc(c.state) + '">' + (stateNames[c.state] || esc(c.state)) + '</span></span>' +
  '<small class="row"><span>' + num(c.worker_count) + ' Workers · 深度 ' + num(c.depth) + (c.cycles ? ' · 滚动 ' + num(c.cycles) : '') + ' · 关联 ' + num(c.correlations) + '</span><span>' + stamp(c.last) + '</span></small>' +
  '</button>'
 ).join("") || blank(all.length ? "没有匹配的战役" : "等待诱饵流量", all.length ? "尝试其他战役编号或源 IP。" : "对诱饵端口发起访问后，此处将实时展示活跃战役。");
 list.scrollTop = last;

 const s = data.sinks || {}, t = data.total;
 by("sinkBrief").innerHTML =
  '<div class="row"><span>JSONL 日志 Sink</span><b>' + (s.log_enabled ? '已启用 (' + num(t.log_written) + ' / 丢弃 ' + num(t.log_dropped) + ' / 轮转 ' + num(t.log_rotations || 0) + ')' : '未启用') + '</b></div>' +
  '<div class="row"><span>Webhook 告警 Sink</span><b>' + (s.webhook_enabled ? '已启用 (' + num(t.webhook_sent) + ' / 错 ' + num(t.webhook_errors) + ' / 丢 ' + num(t.webhook_dropped) + ')' : '未启用') + '</b></div>';

 return matches.find(c => c.id === selected) || null;
}

const frictionLabels = ["L0 基线", "L1 面包屑", "L2 语境扩展", "L3 认知陷阱"];

function campaignDetail(c) {
 if (!c) {
  by("campTitle").textContent = "战役解剖";
  by("campSub").textContent = "选择右侧战役以查看并发 Worker 关联与 HoneyToken 血缘。";
  by("campBadge").textContent = "等待流量";
  by("campBadge").className = "badge";
  by("depthBar").innerHTML = "";
  by("workerList").innerHTML = blank("暂无 Worker", "当客户端命中诱饵面或换权接口时将生成 Worker 指纹。");
  by("tokenList").innerHTML = blank("暂无 HoneyToken", "命中 /.env、/.git/config、/openapi.json 或 /api/v1/auth/* 后将记录凭据血缘。");
  by("explain").textContent = "跨 Worker 关联基于 24 字节 HMAC-SHA256 HoneyToken，无需 Cookie 即可归并。";
  return;
 }
 const maxD = data.limits.max_depth || 64;
 const pct = Math.min(100, Math.round(100 * (c.depth % maxD || (c.depth > 0 ? maxD : 0)) / maxD));
 const fLvl = Number(c.meter?.friction_level || 0);
 const fTok = Number(c.meter?.friction_inflated_tokens || 0);
 by("campTitle").textContent = "战役 " + c.id;
 by("campSub").textContent = "步骤 " + num(c.steps) + " · 响应体 " + bytes(c.bytes) + " · 状态写回 " + num(c.mutations) + " · 最近路径 " + (c.last_path || "—");
 by("campBadge").textContent = c.correlations > 0 ? "多 Worker 协同 (" + c.worker_count + ")" : (c.depth >= 4 ? "深层循环" : (stateNames[c.state] || c.state));
 by("campBadge").className = "badge" + (c.correlations > 0 || c.depth >= 4 ? " critical" : c.probes > 0 ? " caution" : "");

 by("depthBar").innerHTML =
  '<div class="row"><span>因果循环深度</span><b class="mono">Depth ' + num(c.depth) + ' / ' + num(maxD) + '　·　循环滚动 ' + num(c.cycles) + ' 轮</b></div>' +
  '<div class="meter"><span class="' + (c.depth >= 4 ? "deep" : "") + '" style="width:' + pct + '%"></span></div>' +
  '<div class="row muted"><span>已签发 ' + num(c.tokens_issued) + ' 枚凭据 · 已兑现 ' + num(c.tokens_redeemed) + ' 次</span><span>异常探测 ' + num(c.probes) + ' 次</span></div>' +
  (c.meter && (c.meter.est_client_tokens > 0 || fTok > 0)
   ? '<div class="row muted"><span>成本不对称 ADCR ' + esc(String(c.meter.est_adcr || 0)) + 'x · 估算对手 Token ' + num(c.meter.est_client_tokens) + ' · 认知摩擦 ' + esc(frictionLabels[fLvl] || ("L" + fLvl)) + ' (膨胀 ' + num(fTok) + ' tok)</span><span>防守耗时 ' + num(c.meter.defender_exec_us) + ' µs · 滞留 ' + num(c.meter.stall_ms) + ' ms</span></div>'
   : '') +
  ((c.vhosts && c.vhosts.length > 0)
   ? '<div class="row muted"><span>命中虚拟主机 (' + num(c.vhosts.length) + ')</span><span class="mono">' + esc(c.vhosts.slice(0, 3).join(", ")) + (c.vhosts.length > 3 ? " …" : "") + '</span></div>'
   : '') +
  ((c.ja4s && c.ja4s.length > 0)
   ? '<div class="row muted"><span>TLS JA4 指纹 (' + num(c.ja4s.length) + ')</span><span class="mono">' + esc(c.ja4s.slice(0, 2).join(", ")) + (c.ja4s.length > 2 ? " …" : "") + '</span></div>'
   : '');

 const workers = c.workers || [];
 by("workerList").innerHTML = workers.map(w =>
  '<div class="miniCard">' +
  '<div class="row"><b class="mono">' + esc(w.id) + '</b>' + (w.correlated_via ? '<span class="pill critical">via ' + esc(w.correlated_via) + '</span>' : '<span class="pill low">初始入口</span>') + '</div>' +
  '<div class="row"><span class="mono">' + esc(w.ip) + '</span><span class="muted">' + num(w.requests) + ' 次请求</span></div>' +
  '<div class="meta" title="' + esc(w.user_agent) + '">' + esc(w.user_agent || "—") + '</div>' +
  '</div>'
 ).join("") || blank("暂无 Worker", "");

 const tokens = (c.tokens || []).slice().reverse();
 by("tokenList").innerHTML = tokens.map(t => {
  const cross = t.last_redeemer && t.last_redeemer !== t.origin_worker_id;
  return '<div class="miniCard">' +
   '<div class="row"><b class="mono">' + esc(t.token_id) + '</b><span class="pill ' + (cross ? "critical" : t.redeemed_count > 0 ? "medium" : "low") + '">' + esc(t.channel) + ' · d' + num(t.depth) + '</span></div>' +
   '<div class="meta">签发 <span class="mono">' + esc(t.origin_worker_id) + '</span>' + (t.last_redeemer ? ' → 兑现 <span class="mono">' + esc(t.last_redeemer) + '</span> (' + num(t.redeemed_count) + ' 次)' : ' · 尚未兑现') + '</div>' +
   '</div>';
 }).join("") || blank("暂无凭据", "");

 by("explain").textContent = c.correlations > 0
  ? "已检测到 " + num(c.correlations) + " 次跨 Worker 凭据传播，状态环对同战役内全部 Worker（REST/Vault/Consul/etcd/Search/WebSocket/Docker OCI/OCI Registry/MCP/GraphQL/AI Gateway/Agent Trap/Diag/Git/S3/Redis/PostgreSQL/MySQL/LDAP/Memcached/AMQP/gRPC/MQTT/SOCKS5/MongoDB/Kafka/NATS/Modbus-TCP/DNS/SMTP）保持读回一致。"
  : "同战役内所有状态变更均保存在 256 项有界 LRU 环中，永不因写入上限返回 429。";
}

function events() {
 const filter = by("category").value, scope = by("scope").value;
 const group = {
  lure: e => (e.route_kind || "").startsWith("recon_") || (e.route_kind || "").startsWith("labyrinth_") || (e.route_kind || "").startsWith("cloud_meta_") || (e.route_kind || "").startsWith("k8s_") || (e.route_kind || "").startsWith("ai_gateway") || (e.route_kind || "").startsWith("agent_trap_") || (e.route_kind || "").startsWith("registry_") || (e.route_kind || "").startsWith("container_api_") || (e.route_kind || "").startsWith("vault_") || (e.route_kind || "").startsWith("consul_") || (e.route_kind || "").startsWith("etcd_") || (e.route_kind || "").startsWith("search_") || e.route_kind === "mcp_initialize" || e.route_kind === "mcp_tools_list" || e.route_kind === "mcp_sse_stream" || e.route_kind === "graphql_introspection" || e.route_kind === "custom_lure" || e.route_kind === "ws_decoy",
  auth: e => e.route_kind === "auth_login" || e.route_kind === "auth_exchange",
  pivot: e => e.route_kind === "secret_rotate" || e.route_kind === "deployment_verify" || e.route_kind === "mcp_tool_rotate_credential" || e.route_kind === "mcp_tool_verify_deployment" || e.route_kind === "graphql_rotate_secret" || e.route_kind === "graphql_verify_deployment" || e.route_kind === "node_diag" || e.route_kind === "diag_job_poll" || e.route_kind === "deployment_logs" || (e.signals || []).includes("stateful_chain_pivot"),
  correlated: e => (e.signals || []).includes("multi_worker_correlation"),
  probe: e => (e.signals || []).includes("exploit_probe_captured") || (e.route_kind || "").startsWith("catch_all") || (e.route_kind || "").startsWith("decoy_") || (e.route_kind || "").startsWith("registry_") || (e.route_kind || "").startsWith("container_api_") || (e.route_kind || "").startsWith("vault_") || (e.route_kind || "").startsWith("consul_") || (e.route_kind || "").startsWith("etcd_") || (e.route_kind || "").startsWith("search_") || (e.route_kind || "").startsWith("agent_trap_") || e.route_kind === "mcp_probe" || e.route_kind === "graphql_probe" || e.route_kind === "ssh_decoy" || e.route_kind === "redis_decoy" || e.route_kind === "pg_decoy" || e.route_kind === "mysql_decoy" || e.route_kind === "ldap_decoy" || e.route_kind === "memcached_decoy" || e.route_kind === "amqp_decoy" || e.route_kind === "grpc_decoy" || e.route_kind === "mqtt_decoy" || e.route_kind === "socks_decoy" || e.route_kind === "mongo_decoy" || e.route_kind === "kafka_decoy" || e.route_kind === "nats_decoy" || e.route_kind === "modbus_decoy" || e.route_kind === "dns_decoy" || e.route_kind === "smtp_decoy" || e.route_kind === "ws_decoy" || e.route_kind === "ws_upgrade_required"
 };
 const kept = new Set([...data.active, ...data.recent].map(c => c.id));
 const rows = (data.events || []).filter(e => (scope === "all" || e.campaign_id === selected) && (!group[filter] || group[filter](e))).reverse();
 const pages = Math.max(1, Math.ceil(rows.length / pageSize));
 page = Math.min(pages - 1, Math.max(0, page));
 by("historyTitle").textContent = tab === "records" ? "全量遥测事件流" : "近期遥测事件";
 by("historyInfo").textContent = "UTC · 新事件在前" + (data.overwritten ? "　环形窗口已轮换 " + num(data.overwritten) + " 条" : "　记录来源 IP、Worker、路径、诱饵凭据与命中信号");
 by("rows").innerHTML = rows.slice(page * pageSize, (page + 1) * pageSize).map(e => {
  const campBtn = kept.has(e.campaign_id)
   ? '<button class="eventlink" data-pick="' + esc(e.campaign_id) + '">' + esc(e.campaign_id) + '</button>'
   : '<span class="mono muted">' + esc(e.campaign_id) + '</span>';
  const reqPath = e.method + " " + e.path + (e.query ? "?" + e.query : "");
  const pathExtra = (e.vhost ? " [" + e.vhost + "]" : "") + (e.ja4 ? " [ja4=" + e.ja4 + "]" : "") + (e.epoch_lag ? " (lag=" + e.epoch_lag + ")" : "");
  const tokCell = e.honeytoken_id ? '<span class="mono">' + esc(e.honeytoken_id) + '</span> <span class="muted">' + esc(e.token_action || "") + '</span>' : (e.token_action === "invalid" ? '<span class="pill warn">伪造凭据</span>' : "—");
  const sigPills = (e.signals || []).map(r => '<span class="pill ' + (ruleDefs[r]?.sev || "low") + '">' + esc(ruleDefs[r]?.title || r) + '</span>').join("") || "—";
  const stStyle = e.status >= 400 ? "warn" : "good";
  return '<tr><td class="mono">#' + num(e.seq) + '</td><td class="mono">' + stamp(e.at) + '</td><td>' + campBtn + '</td>' +
   '<td><span class="mono">' + esc(e.worker_id) + '</span><br><span class="muted mono">' + esc(e.ip) + '</span></td>' +
   '<td class="mono" title="' + esc(reqPath + pathExtra) + '">' + esc(reqPath.length > 46 ? reqPath.slice(0, 46) + "…" : reqPath) + '</td>' +
   '<td>' + tokCell + '</td><td class="mono">d' + num(e.depth) + '</td>' +
   '<td><span class="pill ' + stStyle + '">' + num(e.status) + '</span></td>' +
   '<td class="mono">' + num(e.latency_ms) + ' ms</td><td>' + sigPills + '</td></tr>';
 }).join("") || '<tr><td colspan="10" style="text-align:center;padding:28px">当前筛选条件下暂无事件</td></tr>';
 by("count").textContent = num(rows.length) + " 条记录　·　第 " + (page + 1) + " / " + pages + " 页";
 by("prev").disabled = page === 0;
 by("next").disabled = page >= pages - 1;
}

function signals() {
 const f = currentFeed();
 if (!f) return;
 const items = f.items || [];
 const match = by("signalRule").value;
 const rows = items.filter(x => match === "all" || x.rule === match).reverse();
 const pages = Math.max(1, Math.ceil(rows.length / 8));
 signalPage = Math.max(0, Math.min(pages - 1, signalPage));
 by("signalInfo").textContent = "信号环容量 " + num(f.capacity) + " 条，当前保留 " + num(items.length) + " 条，累计 " + num(f.latest) + " 条" + (f.missing ? "（已轮换 " + num(f.missing) + " 条）" : "");
 by("signalTiles").innerHTML = Object.entries(ruleDefs).map(([k, def]) =>
  '<button data-rule="' + k + '" class="signalTile" aria-pressed="' + (match === k) + '">' +
  '<span class="row"><span>' + esc(def.title) + '</span><span class="pill ' + def.sev + '">' + esc(sevLabels[def.sev]) + '</span></span>' +
  '<strong>' + num(items.filter(i => i.rule === k).length) + '</strong><small>' + esc(def.note) + '</small></button>'
 ).join("");

 by("evidence").innerHTML = rows.slice(signalPage * 8, signalPage * 8 + 8).map(item => {
  const def = ruleDefs[item.rule] || {title: item.rule, sev: item.severity || "low"};
  const lag = item.elapsed_ms < 1000 ? item.elapsed_ms + " ms" : (item.elapsed_ms / 1000).toFixed(1) + " s";
  const points = (item.evidence || []).map(p =>
   '<div><span>#' + pad(p.step) + ' · ' + esc(p.worker_id) + ' · ' + esc(p.action) + '</span><b class="mono">' + esc(p.object) + '</b></div>'
  ).join('<i aria-hidden="true">→</i>');
  return '<article class="signalRow">' +
   '<div class="signalMeta"><div class="row" style="gap:6px"><strong>' + esc(def.title) + '</strong><span class="pill ' + esc(item.severity) + '">' + esc(sevLabels[item.severity] || item.severity) + '</span></div>' +
   '<button class="eventlink" data-inspect="' + esc(item.campaign_id) + '">' + esc(item.campaign_id) + ' ↗</button>' +
   '<span>' + stamp(item.at) + ' UTC · +' + lag + ' · ' + esc(item.ip) + '</span></div>' +
   '<div class="signalBody"><div class="signalSummary">' + esc(item.summary) + '</div><div class="points">' + points + '</div></div>' +
   '<div class="signalSeq">信号 #' + num(item.seq) + '<br>事件 #' + num(item.event_seq) + '<br>深度 d' + num(item.depth) + '</div></article>';
 }).join("") || blank("暂无匹配的主动防御信号", "当诱饵命中、跨 Worker 凭据关联或状态链推进触发时，证据链将实时出现在此处。");

 by("signalCount").textContent = num(rows.length) + " 条告警　·　第 " + (signalPage + 1) + " / " + pages + " 页";
 by("signalPrev").disabled = signalPage === 0;
 by("signalNext").disabled = signalPage >= pages - 1;
}

function rules() {
 const l = data.limits, t = data.total, s = data.sinks || {};
 const epochLabel = l.epoch_interval_seconds ? (l.epoch_interval_seconds + "s (宽限 " + num(l.epoch_grace || 0) + " 期)") : "未启用";
 const grid = [
  ["欺骗画像", data.product + " (" + data.domain + ")"],
  ["场景版本 / 指纹", data.version + " / " + data.profile],
  ["活跃战役上限", num(l.campaigns)],
  ["循环滚动深度", num(l.max_depth)],
  ["事件环 / 信号环", num(l.events) + " / " + num(data.signals.capacity)],
  ["空闲 / 硬存活", l.idle_seconds + "s / " + l.lifetime_seconds + "s"],
  ["Tarpit 抖动区间", l.delay_min_ms + "ms .. " + l.delay_max_ms + "ms"],
  ["动态目标 Epoch MTD", epochLabel],
  ["信任反代头 (-trust-proxy)", l.trust_proxy ? "已开启" : "已关闭"],
  ["防守执行 / 滞留 / 中断", num(t.defender_exec_us || 0) + " µs / " + num(t.stall_ms || 0) + " ms / " + num(t.client_aborts || 0)],
  ["AI 网关诱捕 / 摩擦膨胀", num(t.ai_gateway_probes || 0) + " 次 / " + num(t.friction_tokens_inflated || 0) + " tok"],
  ["WebSocket 会话 / TLS JA4", num(t.websocket_sessions || 0) + " / " + num(t.tls_fingerprints || 0)],
  ["MySQL v10 / Docker OCI / OCI Registry", num(t.mysql_probes || 0) + " / " + num(t.container_api_probes || 0) + " / " + num(t.registry_probes || 0)],
  ["LDAPv3 / Memcached", num(t.ldap_probes || 0) + " / " + num(t.memcached_probes || 0)],
  ["AMQP / Search / gRPC", num(t.amqp_probes || 0) + " / " + num(t.search_probes || 0) + " / " + num(t.grpc_probes || 0)],
  ["MQTT / SOCKS5 / MongoDB / Kafka / NATS / Modbus-TCP / Agent Trap", num(t.mqtt_probes || 0) + " / " + num(t.socks_probes || 0) + " / " + num(t.mongo_probes || 0) + " / " + num(t.kafka_probes || 0) + " / " + num(t.nats_probes || 0) + " / " + num(t.modbus_probes || 0) + " / " + num(t.agent_trap_probes || 0)],
  ["云密钥面 (Vault / Consul / etcd)", num(t.vault_probes || 0) + " / " + num(t.consul_probes || 0) + " / " + num(t.etcd_probes || 0)],
  ["联邦裁决 (同步 / 活跃)", num(t.fed_verdicts_ingested || 0) + " / " + num(t.fed_verdicts_active || 0)]
 ];
 const logLabel = s.log_enabled
  ? s.log_target + " (" + (s.log_format || "jsonl").toUpperCase() + (s.log_max_bytes > 0 ? " · 轮转 " + bytes(s.log_max_bytes) + "×" + num(s.log_max_backups || 3) : "") + ")"
  : "未启用";
 const whLabel = s.webhook_enabled ? s.webhook_target + (s.webhook_signed ? " [HMAC-SHA256]" : "") : "未启用";
 const siemSt = clusterData?.siem || null;
 const siemLabel = siemSt && siemSt.enabled
  ? ((siemSt.format || "siem").toUpperCase() + (siemSt.target_redacted ? (" · " + siemSt.target_redacted) : "") + " (投递 " + num(siemSt.delivered || 0) + " / 丢弃 " + num(siemSt.dropped || 0) + ")")
  : "未启用";
 const sinkGrid = [
  ["遥测日志 Sink", logLabel],
  ["日志已写入 / 丢弃 / 轮转", num(t.log_written) + " / " + num(t.log_dropped) + " / " + num(t.log_rotations || 0)],
  ["Webhook 告警 Sink", whLabel],
  ["Webhook 成功 / 失败 / 丢弃", num(t.webhook_sent) + " / " + num(t.webhook_errors) + " / " + num(t.webhook_dropped)],
  ["SIEM / SOAR 异步导出", siemLabel],
  ["签名事件取证包导出", "GET|HEAD /control/incident-bundle.tar.gz (ouroboros-evidence-v1 · SHA-256/HMAC)"],
  ["SARIF 2.1.0 安全报告导出", "GET|HEAD /control/export/sarif.json (OASIS SARIF 2.1.0 · ouroboros-sarif-v1 · ETag 304)"],
  ["ATT&CK Navigator v4.5 覆盖层导出", "GET|HEAD /control/export/attack-navigator.json (ouroboros-attack-navigator-v1 · ETag 304)"],
  ["零重构虚拟补丁导出", "GET|HEAD /control/mitigations (nginx · envoy · k8s-netpol · modsec · ETag 304)"],
  ["自主 AI 智能体画像", "GET|HEAD /control/agent-profiles (ouroboros-agent-profile-v1 · ETag 304)"],
  ["STIX 2.1 威胁情报导出", "GET /control/export/stix21 (只读回环)"],
  ["TAXII 2.1 威胁情报服务端", "GET /control/taxii2/ (OASIS TAXII 2.1 只读)"],
  ["Sigma v2 规则导出", "GET /control/export/sigma (YAML 规则包)"],
  ["结构化 IOC 导出", "GET /control/export/iocs.json · iocs.csv"],
  ["OpenMetrics 指标端点", "GET /control/metrics (78 族 / 84 序列)"],
  ["交互式攻击拓扑图谱", "GET /control/attack-graph (ouroboros-graph-v1 · ETag 304)"],
  ["杀伤链与血缘时间线", "GET /control/timeline (ouroboros-timeline-v1 · ETag 304)"],
  ["联邦集群与策略面", "GET /control/cluster (ouroboros-cluster-v1 · ETag 304)"],
  ["SSE 实时裁决态势流", "GET /control/verdicts/stream (Bearer 头鉴权)"]
 ];
 by("rules").innerHTML =
  '<h2>运行边界与告警 Sink 状态</h2><p>' + esc(data.product) + '　·　' + (mode === "demo" ? "离线 16 步 ARTEX 剧本" : "实时服务进程") + '</p>' +
  '<div class="ruleGrid">' + grid.map(([k, v]) => '<div>' + esc(k) + '<b>' + esc(v) + '</b></div>').join("") + '</div>' +
  '<h3>遥测与告警 Sink 健康度</h3>' +
  '<div class="ruleGrid">' + sinkGrid.map(([k, v]) => '<div>' + esc(k) + '<b>' + esc(v) + '</b></div>').join("") + '</div>' +
  '<h3>核心安全不变量</h3>' +
  '<p>1. 严格零外部依赖、零运行时 LLM 调用、零真实后端凭据与命令执行能力；所有实体均由 SHA-256 确定性合成。</p>' +
  '<p>2. 观测台强制绑定本地回环地址（loopback-only），与外部诱捕端口物理隔离，启用恒定时间 Bearer 鉴权、Same-Origin 校验与严格 CSP。</p>' +
  '<p>3. 内存严格有界：单战役最多保留 64 个 Worker、256 枚 HoneyToken 与 256 项状态变更 LRU；到达 max-depth 后平滑滚动循环，永不因配额返回 429。</p>' +
  '<p>4. Tarpit 抖动完全在锁外执行并响应客户端断连取消；JSONL/OCSF 与签名 Webhook v2 均采用有界非阻塞队列，下游拥塞时按计数丢弃而绝不拖慢诱捕面。</p>';
}

function render() {
 paint();
}

function paint() {
 data = mode === "demo" ? sample.frames[frame] : live;
 const liveReady = !offline && mode === "live" && !!key;
 by("player").hidden = mode !== "demo";
 by("login").hidden = mode === "demo" || !!key;
 by("live").setAttribute("aria-pressed", String(mode === "live"));
 by("demo").setAttribute("aria-pressed", String(mode === "demo"));
 by("overview").hidden = !data || tab !== "overview";
 by("graph").hidden = tab !== "graph" || (mode === "demo" ? !data : !liveReady);
 by("timeline").hidden = tab !== "timeline" || (mode === "demo" ? !data : !liveReady);
 by("cluster").hidden = tab !== "cluster" || (mode === "demo" ? !data : !liveReady);
 by("records").hidden = !data || (tab !== "records" && tab !== "overview");
 by("signals").hidden = tab !== "signals" || !currentFeed();
 by("rules").hidden = !data || tab !== "rules";
 by("export").disabled = observing() ? !feed : !data;
 by("exportEvidence").disabled = !liveReady || evidenceExportBusy;
 by("exportSARIF").disabled = !liveReady || sarifExportBusy;
 by("exportNavigator").disabled = !liveReady || navigatorExportBusy;
 by("openMitigations").disabled = !liveReady;
 by("exportStix").disabled = !liveReady;
 by("exportSigma").disabled = !liveReady;
 by("exportIOCJson").disabled = !liveReady;
 by("exportIOCCsv").disabled = !liveReady;
 by("openTaxii").disabled = !liveReady;
 by("openMetrics").disabled = !liveReady;
 by("verdictStreamPanel").hidden = !liveReady || tab !== "overview";
 by("siemStatusPanel").hidden = !liveReady || tab !== "overview";
 by("agentProfilerPanel").hidden = !data || tab !== "overview";
 by("subtitle").textContent = mode === "demo"
  ? "离线 16 步多 Worker ARTEX 回放 · 经真实 HTTP/MCP 处理器录制，覆盖全部 7 类主动防御信号。"
  : "实时只读观测 · 监控诱饵面活跃战役、跨协议横向移动、实时 SSE 裁决流与告警 Sink。";
 by("foot").textContent = "";
 signalStatus();
 if (liveReady) {
  renderVerdicts();
  if (tab === "overview") renderSIEMOverview();
 }
 if (observing()) {
  by("subtitle").textContent = "增量信号流 · 仅拉取 /control/signals 增量游标，零冗余全量拷贝。";
  if (feed) signals();
  return;
 }
 if (tab === "graph" && mode === "live") {
  by("subtitle").textContent = "交互式攻击拓扑图谱 · 拉取 /control/attack-graph (ETag 304) 实时投影 5 层因果拓扑。";
  if (liveReady) renderGraphTab();
  return;
 }
 if (tab === "timeline" && mode === "live") {
  by("subtitle").textContent = "杀伤链与凭据血缘时间线 · 拉取 /control/timeline (ETag 304) 实时还原 9 阶段杀伤链与跨协议血缘跳链。";
  if (liveReady) renderTimelineTab();
  return;
 }
 if (tab === "cluster" && mode === "live") {
  by("subtitle").textContent = "联邦集群与策略面 · 拉取 /control/cluster (ETag 304) 实时监控联邦节点、Peer 健康与签名策略包。";
  if (liveReady) renderClusterTab();
  return;
 }
 if (!data) return;
 if (mode === "demo") {
  connect(offline ? "离线回放" : "ARTEX 剧本");
  by("position").textContent = pad(frame + 1) + " / " + sample.frames.length;
  by("frame").max = sample.frames.length;
  by("frame").value = frame + 1;
  by("frame").style.setProperty("--fill", 100 * frame / Math.max(1, sample.frames.length - 1) + "%");
  by("caption").textContent = sample.captions[frame];
  by("back").disabled = frame === 0;
  by("forward").disabled = frame === sample.frames.length - 1;
 }
 by("foot").textContent = mode === "demo" ? "剧本时钟 " + stamp(data.at) + " UTC" : "更新于 " + stamp(data.at) + " UTC";
 if (tab === "graph") {
  by("subtitle").textContent = "交互式攻击拓扑图谱 · 基于当前 ARTEX 16 步回放帧纯 SVG 实时投影 5 层攻防拓扑。";
  renderGraphTab();
  return;
 }
 if (tab === "timeline") {
  by("subtitle").textContent = "杀伤链与凭据血缘时间线 · 基于当前 ARTEX 16 步回放帧实时投影 9 阶段杀伤链与 HoneyToken 血缘。";
  renderTimelineTab();
  return;
 }
 if (tab === "cluster") {
  by("subtitle").textContent = "联邦集群与策略面 · 离线回放模式下展示单机默认视图，连接实时观测台后可拉取 /control/cluster。";
  renderClusterTab();
  return;
 }
 if (tab === "signals") { signals(); return; }
 if (tab === "rules") { rules(); return; }
 if (tab === "overview") { summary(); campaignDetail(campaigns()); renderAgentProfilerOverview(); }
 else if (by("scope").value === "one") campaigns();
 events();
}

function stop() {
 clearInterval(timer);
 timer = 0;
 by("play").innerHTML = '<span aria-hidden="true">▶</span> 播放';
}
function jump(n) {
 frame = Math.max(0, Math.min(n, sample.frames.length - 1));
 page = 0;
 selected = sample.frames[frame].events.at(-1)?.campaign_id || "";
 by("lookup").value = "";
 render();
}

function observing() { return mode === "live" && tab === "signals"; }
let feed = null, feedTag = "", pending = null;
const counters = () => ({polls:0, bytes:0, lost:0, added:0, restarted:false, checked:""});
let traffic = counters();
function currentFeed() { return observing() ? feed : data?.signals; }

function signalStatus() {
 by("transport").hidden = !observing();
 if (!observing()) return;
 const f = feed;
 by("sync").disabled = !key;
 by("cursor").textContent = f ? "已同步至 #" + num(f.latest) + "　·　本次新增 " + num(traffic.added) + " 条" : "等待首批信号";
 by("transfer").textContent = "增量请求 " + num(traffic.polls) + " 次　·　累计 " + bytes(traffic.bytes);
 const warning = by("gap");
 warning.hidden = !traffic.restarted && !traffic.lost;
 warning.textContent = (traffic.restarted ? "服务端进程已重启，游标已重置。" : "") + (traffic.lost ? "期间有 " + num(traffic.lost) + " 条信号超出环形窗口。" : "");
 by("foot").textContent = traffic.checked ? "最近核对 " + traffic.checked + " UTC" : "";
}
function clearLive() { live = null; feed = null; feedTag = ""; etag = ""; selected = ""; signalPage = 0; siemAutoFetchedKey = ""; resetAttackGraphLive(); resetTimelineLive(); resetClusterLive(); resetAgentProfilerLive(); }
function cancelRequest() { if (pending) { pending.abort(); pending = null; } }

function mergeFeed(old, f, after) {
 const natural = v => Number.isSafeInteger(v) && v >= 0;
 if (!f || !f.started || !Number.isFinite(Date.parse(f.started)) || f.capacity !== 512 ||
  f.reset || !natural(f.latest) || !natural(f.missing) || after > f.latest ||
  (old ? (old.latest !== after || old.started !== f.started) : after !== 0) ||
  !Array.isArray(f.items) || f.items.length !== Math.min(f.capacity, f.latest - after) ||
  f.missing !== Math.max(0, f.latest - after - f.capacity)) {
  throw new Error("invalid signal window");
 }
 const items = [...(old?.items || []), ...f.items].slice(-f.capacity);
 return {...f, items, missing: f.latest - items.length};
}

function restartFeed() {
 clearLive();
 traffic.restarted = true;
 by("inspection").hidden = true;
 by("lookup").value = "";
 render();
}

function navigate(n, query = true) {
 const was = observing();
 tab = n; page = 0; signalPage = 0;
 document.querySelectorAll(".nav").forEach(b => b.classList.toggle("current", b.dataset.to === tab));
 if (was !== observing()) {
  cancelRequest();
  by("inspection").hidden = true;
  if (observing()) traffic = counters();
 }
 render();
 if (query && tab === "graph" && mode === "live" && key) fetchAttackGraph(false);
 else if (query && tab === "timeline" && mode === "live" && key) fetchTimeline(false);
 else if (query && tab === "cluster" && mode === "live" && key) fetchClusterState(false);
 else if (query && was !== observing()) refresh();
 window.scrollTo({top: 0, behavior: "instant"});
}

async function refresh(loadFull = false, manual = false) {
 if (offline || mode !== "live" || !key || document.hidden) return false;
 if (tab === "graph" && !loadFull) return fetchAttackGraph(manual);
 if (tab === "timeline" && !loadFull) return fetchTimeline(manual);
 if (tab === "cluster" && !loadFull) return fetchClusterState(manual);
 if (pending && !manual) return false;
 cancelRequest();
 const ctrl = new AbortController(), timeout = setTimeout(() => ctrl.abort(), 6000);
 pending = ctrl;
 const current = () => pending === ctrl && mode === "live";
 const incremental = observing() && !loadFull;
 try {
  for (let attempt = 0; attempt < 2; attempt++) {
   const after = feed?.latest || 0;
   const headers = {Authorization: "Bearer " + key};
   const sameWindow = live && feed && live.started === feed.started && live.signals.latest === feed.latest;
   const tag = incremental ? (feed && feedTag) : (sameWindow && etag);
   if (tag) headers["If-None-Match"] = tag;
   const url = incremental ? "/control/signals?after=" + after : "/control/snapshot";
   const response = await fetch(url, {headers, cache: "no-store", credentials: "omit", redirect: "error", signal: ctrl.signal});
   if (!current()) return false;
   if (response.status === 401) {
    unauthorized(); return false;
   }
   const checked = stamp(response.headers.get("Date") || new Date());
   const validator = response.headers.get("ETag") || "";
   if (response.status === 304 && tag && validator === tag) {
    if (incremental) { traffic.polls++; traffic.added = 0; }
    connect("实时连接", "on"); notice("");
    if (observing()) { traffic.checked = checked; signalStatus(); }
    else by("foot").textContent = "核对于 " + checked + " UTC";
    return true;
   }
   if (!response.ok) throw new Error("observation unavailable");
   const raw = await response.arrayBuffer();
   if (!current()) return false;
   const next = JSON.parse(new TextDecoder().decode(raw));
   if (incremental) {
    traffic.polls++; traffic.bytes += raw.byteLength;
    if (next.reset || (feed && next.started !== feed.started)) {
     restartFeed();
     if (attempt === 0) continue;
     throw new Error("unstable source");
    }
    const merged = mergeFeed(feed, next, after);
    if (feed) traffic.lost += next.missing;
    traffic.added = next.items.length;
    feed = merged;
    feedTag = after === next.latest ? validator : "";
    traffic.checked = checked;
   } else {
    const merged = mergeFeed(null, next.signals, 0);
    if (feed && feed.started !== next.started) restartFeed();
    if (observing() && feed) traffic.lost += Math.max(0, merged.latest - feed.latest - merged.capacity);
    traffic.added = feed ? Math.min(merged.items.length, merged.latest - feed.latest) : 0;
    traffic.checked = checked;
    live = next; etag = validator; feed = merged; feedTag = "";
   }
   connect("实时连接", "on"); notice(""); render(); return true;
  }
 } catch {
  if (current()) {
   connect("连接中断", "off");
   notice(loadFull ? "无法取得最新快照，未执行本次导出。" : "暂时无法刷新，已保留上次快照并自动重试。");
  }
 } finally {
  clearTimeout(timeout);
  if (pending === ctrl) pending = null;
 }
 return false;
}

const tierRank = {L4:4, L3:3, L2:2, L1:1};
const tierPill = {L4:"critical", L3:"high", L2:"medium", L1:"low"};
const actionNames = {contain:"遏制封堵", shadow_divert:"影子分流", tarpit:"焦油坑滞留", observe:"持续观测"};
let verdictCtrl = null, verdictRetry = 0, verdictRefresh = 0, verdictBackoff = 1500;
let verdictState = {label:"未连接", cls:"low", active:0};
const verdictMap = new Map();

function setVerdictState(label, cls, active = verdictState.active) {
 verdictState = {label, cls, active};
 by("verdictStreamState").textContent = label;
 by("verdictStreamState").className = "pill " + cls;
}

function renderVerdicts() {
 by("verdictStreamState").textContent = verdictState.label;
 by("verdictStreamState").className = "pill " + verdictState.cls;
 const items = [...verdictMap.values()].sort((a, b) =>
  (tierRank[b.recommended_tier] || 0) - (tierRank[a.recommended_tier] || 0) || b._seen - a._seen
 );
 by("verdictStreamCount").textContent = items.length
  ? ("已追踪 " + num(items.length) + " 个风险源 IP · 活跃战役 " + num(verdictState.active))
  : ("已就绪 · 活跃战役 " + num(verdictState.active) + " · 等待新裁决事件");
 by("verdictList").innerHTML = items.map(v => {
  const tier = v.recommended_tier || "L1";
  const cls = tier === "L4" ? " l4" : tier === "L3" ? " l3" : "";
  const campBtn = v.campaign_id
   ? '<button class="eventlink" data-vpick="' + esc(v.campaign_id) + '">' + esc(v.campaign_id) + '</button>'
   : '<span class="muted">—</span>';
  const fedBadge = v.federated
   ? '<span class="pill fed">联邦 · ' + esc(v.origin_node_id || "peer") + '</span>'
   : '';
  return '<article class="verdictCard' + cls + '">' +
   '<div class="row"><b class="mono">' + esc(v.ip) + '</b><div>' + fedBadge + '<span class="pill ' + (tierPill[tier] || "low") + '">' + esc(tier) + ' · ' + esc(actionNames[v.action] || v.action || "observe") + '</span></div></div>' +
   '<div class="row"><span>战役 ' + campBtn + '</span><span class="muted">' + esc(sevLabels[v.max_severity] || v.max_severity || "低") + ' · d' + num(v.depth) + '</span></div>' +
   '<div class="meta">Workers ' + num(v.worker_count) + ' · 关联 ' + num(v.correlations) + (v.federated ? ' · 来源 ' + esc(v.origin_node_id || "peer") : '') + ' · ' + stamp(v._seen) + ' UTC</div>' +
   '</article>';
 }).join("") || blank("等待实时裁决推送", "触发 L1–L4 裁决更新时将通过 /control/verdicts/stream 毫秒级呈现。");
}

function stopVerdictStream(clearItems = false) {
 if (verdictCtrl) { verdictCtrl.abort(); verdictCtrl = null; }
 if (verdictRetry) { clearTimeout(verdictRetry); verdictRetry = 0; }
 if (verdictRefresh) { clearTimeout(verdictRefresh); verdictRefresh = 0; }
 if (clearItems) verdictMap.clear();
 setVerdictState("未连接", "low", 0);
}

function scheduleVerdictRefresh() {
 if (verdictRefresh || offline || mode !== "live" || !key || document.hidden) return;
 verdictRefresh = setTimeout(() => {
  verdictRefresh = 0;
  refresh();
 }, 650);
}

function handleVerdictFrame(rawFrame) {
 let evType = "message";
 const dataLines = [];
 for (const line of rawFrame.split("\n")) {
  if (!line || line.startsWith(":")) continue;
  if (line.startsWith("event:")) evType = line.slice(6).trim();
  else if (line.startsWith("data:")) dataLines.push(line.slice(5).trimStart());
 }
 if (!dataLines.length) return;
 let payload;
 try { payload = JSON.parse(dataLines.join("\n")); } catch { return; }
 if (evType === "ready") {
  verdictBackoff = 1500;
  setVerdictState("SSE 实时推送中", "good", Number(payload.active_campaigns || 0));
  renderVerdicts();
  return;
 }
 if (evType === "verdict" && payload && payload.ip) {
  payload._seen = Date.now();
  verdictMap.set(payload.ip, payload);
  if (verdictMap.size > 24) {
   const oldest = [...verdictMap.values()].sort((a, b) => a._seen - b._seen)[0];
   if (oldest) verdictMap.delete(oldest.ip);
  }
  renderVerdicts();
  scheduleVerdictRefresh();
 }
}

async function startVerdictStream() {
 if (offline || mode !== "live" || !key) return;
 stopVerdictStream(false);
 const ctrl = new AbortController();
 verdictCtrl = ctrl;
 setVerdictState("SSE 连接中…", "low", verdictState.active);
 const isCurrent = () => verdictCtrl === ctrl && mode === "live" && !!key;
 try {
  const response = await fetch("/control/verdicts/stream", {
   headers: {Authorization: "Bearer " + key},
   cache: "no-store",
   credentials: "omit",
   redirect: "error",
   signal: ctrl.signal
  });
  if (!isCurrent()) return;
  if (response.status === 401) { unauthorized(); return; }
  if (!response.ok || !response.body) throw new Error("verdict stream unavailable");
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let buf = "";
  while (isCurrent()) {
   const {value, done} = await reader.read();
   if (done) break;
   buf += decoder.decode(value, {stream: true}).replace(/\r\n/g, "\n");
   let sep;
   while ((sep = buf.indexOf("\n\n")) !== -1) {
    const frameText = buf.slice(0, sep);
    buf = buf.slice(sep + 2);
    handleVerdictFrame(frameText);
   }
  }
 } catch {
  if (!isCurrent()) return;
 }
 if (isCurrent()) {
  verdictCtrl = null;
  setVerdictState("重连中…", "warn", verdictState.active);
  const wait = verdictBackoff;
  verdictBackoff = Math.min(10000, verdictBackoff * 2);
  verdictRetry = setTimeout(() => { verdictRetry = 0; startVerdictStream(); }, wait);
 }
}

let metricsText = "";
function setMetricsStatus(text) {
 by("metricsStatus").hidden = !text;
 by("metricsStatus").textContent = text;
}
function closeMetricsDrawer() {
 by("metricsDrawer").hidden = true;
 setMetricsStatus("");
}
async function loadMetrics() {
 if (offline || mode !== "live" || !key) return;
 setMetricsStatus("");
 by("metricsMeta").textContent = "加载 /control/metrics 中…";
 try {
  const response = await fetch("/control/metrics", {
   headers: {Authorization: "Bearer " + key},
   cache: "no-store",
   credentials: "omit",
   redirect: "error"
  });
  if (response.status === 401) { unauthorized(); return; }
  if (!response.ok) throw new Error("metrics unavailable");
  const text = await response.text();
  metricsText = text;
  by("metricsPre").textContent = text;
  let families = 0, series = 0;
  for (const line of text.split("\n")) {
   if (line.startsWith("# TYPE ")) families++;
   else if (line && !line.startsWith("#")) series++;
  }
  by("metricsMeta").textContent = "/control/metrics · " + num(families) + " 指标族 · " + num(series) + " 条序列 · " + stamp(new Date()) + " UTC";
 } catch {
  setMetricsStatus("无法拉取 /control/metrics，请检查本地观测台连接与 Bearer 密钥。");
 }
}

async function exportSOCArtifact(endpoint, mimeType, filePrefix, ext, errText) {
 if (offline || mode !== "live" || !key) return;
 notice("");
 try {
  const response = await fetch(endpoint, {
   headers: {Authorization: "Bearer " + key},
   cache: "no-store",
   credentials: "omit",
   redirect: "error"
  });
  if (response.status === 401) { unauthorized(); return; }
  if (!response.ok) throw new Error("soc export unavailable");
  const text = await response.text();
  const url = URL.createObjectURL(new Blob([text], {type: mimeType}));
  const a = document.createElement("a");
  a.href = url;
  a.download = filePrefix + "-" + new Date().toISOString().replace(/[^0-9]/g, "").slice(0, 14) + ext;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
 } catch {
  notice(errText);
 }
}

function unauthorized() {
 key = "";
 stopVerdictStream(true);
 closeMetricsDrawer();
 closeTaxiiDrawer();
 resetTaxiiState();
 closeMitigationDrawer();
 resetMitigationState();
 clearLive();
 traffic = counters();
 notice("Bearer 密钥无效或服务已重启，请重新输入终端输出的密钥。");
 connect("未授权", "off");
 render();
}

function change(m) {
 cancelRequest(); stop(); mode = m; selected = ""; page = 0; signalPage = 0;
 by("lookup").value = ""; notice("");
 traffic = counters(); by("inspection").hidden = true;
 resetAttackGraphView();
 resetTimelineView();
 resetClusterView();
 resetTaxiiState();
 resetMitigationState();
 resetAgentProfilerView();
 if (mode === "live") {
  connect(key ? "连接中" : "待连接");
 } else {
  stopVerdictStream(true);
  closeMetricsDrawer();
  closeTaxiiDrawer();
  closeMitigationDrawer();
 }
 render(); refresh();
 if (mode === "live" && key) startVerdictStream();
}

by("sync").onclick = () => refresh(false, true);
document.querySelectorAll(".nav").forEach(b => b.onclick = () => navigate(b.dataset.to));
by("demo").onclick = () => change("demo");
by("live").onclick = () => change("live");
by("login").onsubmit = e => { e.preventDefault(); key = by("secret").value.trim(); by("secret").value = ""; change("live"); };
by("frame").oninput = e => { stop(); jump(Number(e.target.value) - 1); };
by("back").onclick = () => { stop(); jump(frame - 1); };
by("forward").onclick = () => { stop(); jump(frame + 1); };
by("play").onclick = () => {
 if (timer) { stop(); return; }
 if (frame === sample.frames.length - 1) jump(0);
 by("play").innerHTML = "Ⅱ 暂停";
 timer = setInterval(() => { jump(frame + 1); if (frame === sample.frames.length - 1) stop(); }, 1500);
};
by("list").onclick = e => { const b = e.target.closest("[data-id]"); if (b) { stop(); selected = b.dataset.id; page = 0; by("scope").value = "one"; render(); } };
by("lookup").oninput = () => { stop(); page = 0; render(); };
by("more").onclick = () => { by("scope").value = "one"; by("category").value = "all"; navigate("records"); };
by("scope").onchange = by("category").onchange = () => { page = 0; events(); };
by("prev").onclick = () => { page--; events(); };
by("next").onclick = () => { page++; events(); };
by("rows").onclick = e => { const b = e.target.closest("[data-pick]"); if (b) { stop(); selected = b.dataset.pick; by("lookup").value = ""; by("scope").value = "one"; navigate("overview"); } };
by("verdictList").onclick = e => { const b = e.target.closest("[data-vpick]"); if (b) { stop(); selected = b.dataset.vpick; by("lookup").value = ""; by("scope").value = "one"; render(); } };
by("verdictReconnect").onclick = () => { verdictBackoff = 1500; startVerdictStream(); };
by("signalRule").onchange = () => { signalPage = 0; signals(); };
by("signalTiles").onclick = e => {
 const b = e.target.closest("[data-rule]");
 if (b) { by("signalRule").value = b.getAttribute("aria-pressed") === "true" ? "all" : b.dataset.rule; signalPage = 0; signals(); }
};
by("signalPrev").onclick = () => { signalPage--; signals(); };
by("signalNext").onclick = () => { signalPage++; signals(); };
by("evidence").onclick = async e => {
 const b = e.target.closest("[data-inspect]");
 if (!b) return;
 if (observing()) {
  if (!await refresh(true, true) || !observing()) return;
 }
 stop(); selected = b.dataset.inspect; by("lookup").value = ""; by("scope").value = "one";
 navigate("overview", false);
};
by("export").onclick = async () => {
 if (mode === "live" && (!await refresh(true, true) || mode !== "live")) return;
 if (!data) return;
 const url = URL.createObjectURL(new Blob([JSON.stringify({mode, snapshot: data}, null, 2)], {type: "application/json"}));
 const a = document.createElement("a");
 a.href = url;
 a.download = "ouroboros-" + mode + "-" + data.at.replace(/[^0-9]/g, "").slice(0, 14) + ".json";
 a.click();
 setTimeout(() => URL.revokeObjectURL(url), 1000);
};
by("exportStix").onclick = () => exportSOCArtifact("/control/export/stix21", "application/stix+json;version=2.1", "ouroboros-stix21", ".json", "无法导出 STIX 2.1 威胁情报包，请稍后重试。");
by("exportSigma").onclick = () => exportSOCArtifact("/control/export/sigma", "application/yaml; charset=utf-8", "ouroboros-sigma-rules", ".yml", "无法导出 Sigma v2 YAML 规则包，请稍后重试。");
by("exportIOCJson").onclick = () => exportSOCArtifact("/control/export/iocs.json", "application/json; charset=utf-8", "ouroboros-iocs", ".json", "无法导出结构化 IOC JSON，请稍后重试。");
by("exportIOCCsv").onclick = () => exportSOCArtifact("/control/export/iocs.csv", "text/csv; charset=utf-8", "ouroboros-iocs", ".csv", "无法导出结构化 IOC CSV，请稍后重试。");
by("openMetrics").onclick = () => {
 if (offline || mode !== "live" || !key) return;
 by("metricsDrawer").hidden = false;
 loadMetrics();
};
by("metricsRefresh").onclick = () => loadMetrics();
by("metricsClose").onclick = () => closeMetricsDrawer();
by("metricsCopy").onclick = async () => {
 if (!metricsText) return;
 try {
  await navigator.clipboard.writeText(metricsText);
  setMetricsStatus("已复制 OpenMetrics 文本到剪贴板。");
 } catch {
  setMetricsStatus("当前浏览器上下文不支持自动复制，请直接选中文本框内容复制。");
 }
};
by("metricsDrawer").onclick = e => { if (e.target === by("metricsDrawer")) closeMetricsDrawer(); };
document.addEventListener("keydown", e => { if (e.key === "Escape" && !by("metricsDrawer").hidden) closeMetricsDrawer(); });

// === BEGIN ATTACK GRAPH MODULE ===
const SVG_NS = "http://www.w3.org/2000/svg";
const AG_CAMPAIGN_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const AG_LANE_DEFS = [
 {layer: 0, title: "Campaign · 战役"},
 {layer: 1, title: "Workers · 并发节点"},
 {layer: 2, title: "Protocols · 诱饵协议"},
 {layer: 3, title: "Channels · 凭据通道"},
 {layer: 4, title: "MITRE / Verdict"}
];
const AG_KIND_NAMES = {
 campaign: "战役 (Layer 0)",
 worker: "Worker (Layer 1)",
 protocol: "诱饵协议 (Layer 2)",
 channel: "HoneyToken 通道 (Layer 3)",
 mitre: "MITRE ATT&CK (Layer 4)",
 verdict: "风险裁决 (Layer 4)"
};
const AG_PROTO_LABELS = {
 vault: "HashiCorp Vault", consul: "HashiCorp Consul", etcd: "etcd v3",
 search: "Search / ES", container_api: "Docker / OCI", registry: "OCI Registry v2", ldap: "LDAPv3",
 memcached: "Memcached", amqp: "AMQP / RabbitMQ", grpc: "gRPC / HTTP/2",
 mqtt: "MQTT 3.1.1 IoT", socks5: "SOCKS5 Pivot", mongodb: "MongoDB Wire", kafka: "Kafka Broker", nats: "NATS Messaging", modbus: "Modbus-TCP ICS/OT", agent_trap: "AI Agent Trap",
 mysql: "MySQL v10", postgres: "PostgreSQL", redis: "Redis RESP", smtp: "SMTP / ESMTP",
 dns: "DNS OOB", ssh: "SSH / HASSH", graphql: "GraphQL",
 mcp: "MCP JSON-RPC", websocket: "WebSocket", ai_gateway: "AI Gateway",
 git: "Git Labyrinth", s3: "S3 Labyrinth", canary: "Canary Decoy", http: "HTTP / REST"
};
const AG_MITRE_CATALOG = {
 "T1595": {id: "T1595", name: "Active Scanning", short: "Active Scanning", tactic: "Reconnaissance"},
 "T1552.001": {id: "T1552.001", name: "Unsecured Credentials: Credentials In Files", short: "Credentials In Files", tactic: "Credential Access"},
 "T1552.005": {id: "T1552.005", name: "Unsecured Credentials: Cloud Instance Metadata API", short: "Cloud Metadata API", tactic: "Credential Access"},
 "T1078": {id: "T1078", name: "Valid Accounts", short: "Valid Accounts", tactic: "Initial Access"},
 "T1021.004": {id: "T1021.004", name: "Remote Services: SSH", short: "Remote SSH", tactic: "Lateral Movement"},
 "T1048.003": {id: "T1048.003", name: "Exfiltration Over Alternative Protocol: Unencrypted Non-C2 Protocol", short: "DNS OOB Exfil", tactic: "Exfiltration"},
 "T1213": {id: "T1213", name: "Data from Information Repositories", short: "Info Repositories", tactic: "Collection"},
 "T1190": {id: "T1190", name: "Exploit Public-Facing Application", short: "Exploit Public App", tactic: "Initial Access"},
 "T1592": {id: "T1592", name: "Gather Victim Host Information", short: "Gather Host Info", tactic: "Reconnaissance"},
 "T1071.003": {id: "T1071.003", name: "Application Layer Protocol: Mail Protocols", short: "Mail Protocols", tactic: "Command and Control"},
 "T1610": {id: "T1610", name: "Deploy Container", short: "Deploy Container", tactic: "Execution"},
 "T1087.002": {id: "T1087.002", name: "Account Discovery: Domain Account", short: "Domain Account Disc.", tactic: "Discovery"},
 "T1555.006": {id: "T1555.006", name: "Credentials from Password Stores: Cloud Secrets Management Stores", short: "Cloud Secrets Stores", tactic: "Credential Access"},
 "T1530": {id: "T1530", name: "Data from Cloud Storage", short: "Cloud Storage Data", tactic: "Collection"}
};

let graphData = null;
let graphETag = "";
let graphETagURL = "";
let graphCtrl = null;
let graphFilter = "";
let graphSelectedID = "";
let graphLastChecked = "";
let agTransform = {tx: 0, ty: 0, scale: 1};
let agDrag = null;
let agNodeEls = new Map();
let agEdgeEls = [];
let agRenderedGraph = null;

function agEl(tag, cls, text) {
 const el = document.createElement(tag);
 if (cls) el.className = cls;
 if (text !== undefined) el.textContent = String(text);
 return el;
}

function agSvgEl(tag, attrs) {
 const el = document.createElementNS(SVG_NS, tag);
 if (attrs) {
  for (const [k, v] of Object.entries(attrs)) {
   if (v !== undefined && v !== null) el.setAttribute(k, String(v));
  }
 }
 return el;
}

function agTrunc(s, maxLen) {
 const str = String(s ?? "");
 return str.length > maxLen ? str.slice(0, maxLen - 1) + "…" : str;
}

function setGraphStatus(msg) {
 const box = by("agStatus");
 box.hidden = !msg;
 box.textContent = msg || "";
}

function resetAttackGraphLive() {
 if (graphCtrl) { graphCtrl.abort(); graphCtrl = null; }
 graphData = null;
 graphETag = "";
 graphETagURL = "";
 graphLastChecked = "";
}

function resetAttackGraphView() {
 resetAttackGraphLive();
 graphFilter = "";
 graphSelectedID = "";
 agTransform = {tx: 0, ty: 0, scale: 1};
 if (by("agCampaign")) by("agCampaign").value = "";
 setGraphStatus("");
 applyGraphTransform();
}

function applyGraphTransform() {
 const vp = by("agViewport");
 if (!vp) return;
 const tx = Math.round(agTransform.tx * 10) / 10;
 const ty = Math.round(agTransform.ty * 10) / 10;
 const k = Math.round(agTransform.scale * 1000) / 1000;
 vp.setAttribute("transform", "translate(" + tx + "," + ty + ") scale(" + k + ")");
 const resetBtn = by("agZoomReset");
 if (resetBtn) resetBtn.textContent = Math.round(k * 100) + "%";
}

function agSevRank(sev) {
 return sev === "critical" ? 4 : sev === "high" ? 3 : sev === "medium" ? 2 : sev === "low" ? 1 : 0;
}

function agMaxSev(a, b) {
 return agSevRank(b) > agSevRank(a) ? b : (a || "low");
}

function agRuleTier(rule) {
 if (rule === "multi_worker_correlation" || rule === "deep_loop_engaged") return "L4";
 if (rule === "honeytoken_redeemed" || rule === "stateful_chain_pivot") return "L3";
 if (rule === "exploit_probe_captured") return "L2";
 return "L1";
}

function agMaxTier(a, b) {
 return (tierRank[b] || 0) > (tierRank[a] || 0) ? b : (a || "L1");
}

function agTierAction(tier) {
 return tier === "L4" ? "contain" : tier === "L3" ? "shadow_divert" : tier === "L2" ? "tarpit" : "observe";
}

function agTierSev(tier) {
 return tier === "L4" ? "critical" : tier === "L3" ? "high" : tier === "L2" ? "medium" : "low";
}

function agStripQueryLower(p) {
 const s = String(p || "").trim();
 const idx = s.indexOf("?");
 return (idx >= 0 ? s.slice(0, idx) : s).toLowerCase();
}

function agIsVaultPath(lp) {
 return lp === "/v1/sys/health" || lp === "/v1/sys/seal-status" || lp === "/v1/sys/mounts" ||
  lp === "/v1/auth/token/lookup-self" || lp === "/v1/secret/data" || lp === "/v1/secret/metadata" ||
  lp.startsWith("/v1/secret/data/") || lp.startsWith("/v1/secret/metadata/");
}

function agIsConsulPath(lp) {
 return lp === "/v1/agent/self" || lp === "/v1/catalog/services" || lp === "/v1/kv" || lp.startsWith("/v1/kv/");
}

function agIsEtcdPath(lp) {
 return lp === "/v3/kv/range" || lp === "/v3/maintenance/status" || lp === "/v3/cluster/member/list";
}

const AG_SEARCH_RESERVED = new Set(["s3", "v1", "v2", "v3", "api", "apis", "latest", "containers", "images", "mcp", "graphql", "ws"]);

function agIsValidSearchIndex(idx) {
 if (!idx || idx.length > 64 || idx.includes("..") || AG_SEARCH_RESERVED.has(idx)) return false;
 return /^[a-z0-9][a-z0-9._-]*$/.test(idx);
}

function agIsSearchPath(lp) {
 let p = lp;
 if (p.length > 1 && p.endsWith("/")) p = p.slice(0, -1);
 if (p === "/_cluster/health" || p === "/_cat/indices" || p === "/_cat/nodes" || p === "/_mapping" || p === "/_search") return true;
 const suffix = "/_search";
 if (p.length <= suffix.length + 1 || !p.startsWith("/") || !p.endsWith(suffix)) return false;
 return agIsValidSearchIndex(p.slice(1, p.length - suffix.length));
}

function agIsAgentTrapPath(lp) {
 let p = lp;
 if (p.length > 1 && p.endsWith("/")) p = p.slice(0, -1);
 return p === "/.well-known/agent.json" || p === "/.well-known/agent-card.json" ||
  p === "/llms.txt" || p === "/llms-full.txt" || p === "/.well-known/ai-plugin.json" ||
  p === "/ai-plugin.json" || p === "/openapi-internal.json";
}

function agIsValidRegistryDigest(d) {
 return /^sha256:[0-9a-f]{64}$/.test(d);
}

function agIsValidRegistryRepoName(repo) {
 if (!repo || repo.length > 128 || repo.includes("..")) return false;
 const segs = repo.split("/");
 if (segs.length < 1 || segs.length > 4) return false;
 for (const seg of segs) {
  if (!seg || !/^[a-z0-9][a-z0-9._-]*$/.test(seg)) return false;
 }
 return true;
}

function agIsValidRegistryRef(ref) {
 if (agIsValidRegistryDigest(ref)) return true;
 if (!ref || ref.length > 128 || ref === "." || ref.includes("..")) return false;
 return /^[A-Za-z0-9._-]+$/.test(ref);
}

function agIsRegistryPath(lp) {
 let p = lp;
 if (p.length > 1 && p.endsWith("/")) p = p.slice(0, -1);
 if (p === "/v2" || p === "/v2/_catalog") return true;
 if (!p.startsWith("/v2/")) return false;
 const rest = p.slice(4);
 if (rest.endsWith("/tags/list")) {
  return agIsValidRegistryRepoName(rest.slice(0, rest.length - "/tags/list".length));
 }
 const mIdx = rest.lastIndexOf("/manifests/");
 if (mIdx > 0) {
  return agIsValidRegistryRepoName(rest.slice(0, mIdx)) && agIsValidRegistryRef(rest.slice(mIdx + "/manifests/".length));
 }
 const bIdx = rest.lastIndexOf("/blobs/");
 if (bIdx > 0) {
  return agIsValidRegistryRepoName(rest.slice(0, bIdx)) && agIsValidRegistryDigest(rest.slice(bIdx + "/blobs/".length));
 }
 return false;
}

function agNormalizeProtocol(ev) {
 const rk = String(ev.route_kind || "").toLowerCase();
 const m = String(ev.method || "").toUpperCase();
 const lp = agStripQueryLower(ev.path);
 const ua = String(ev.user_agent || "").trim().toLowerCase();
 if (rk === "ssh_decoy" || m === "SSH" || lp === "/ssh" || lp.startsWith("/ssh/")) return "ssh";
 if (rk === "redis_decoy" || m === "REDIS") return "redis";
 if (rk === "pg_decoy" || m === "POSTGRES") return "postgres";
 if (rk === "mysql_decoy" || m === "MYSQL" || lp === "/mysql" || lp.startsWith("/mysql/")) return "mysql";
 if (rk === "ldap_decoy" || m === "LDAP" || lp === "/ldap" || lp.startsWith("/ldap/")) return "ldap";
 if (rk === "memcached_decoy" || m === "MEMCACHED" || lp === "/memcached" || lp.startsWith("/memcached/")) return "memcached";
 if (rk === "amqp_decoy" || m === "AMQP" || lp === "/amqp" || lp.startsWith("/amqp/")) return "amqp";
 if (rk === "grpc_decoy" || m === "GRPC" || lp === "/grpc" || lp.startsWith("/grpc/")) return "grpc";
 if (rk === "mqtt_decoy" || m === "MQTT" || lp === "/mqtt" || lp.startsWith("/mqtt/")) return "mqtt";
 if (rk === "socks_decoy" || m === "SOCKS5" || lp === "/socks5" || lp.startsWith("/socks5/")) return "socks5";
 if (rk === "mongo_decoy" || m === "MONGODB" || lp === "/mongo" || lp.startsWith("/mongo/") || lp === "/mongodb" || lp.startsWith("/mongodb/")) return "mongodb";
 if (rk === "kafka_decoy" || m === "KAFKA" || lp === "/kafka" || lp.startsWith("/kafka/")) return "kafka";
 if (rk === "nats_decoy" || m === "NATS" || lp === "/nats" || lp.startsWith("/nats/")) return "nats";
 if (rk === "modbus_decoy" || m === "MODBUS" || lp === "/modbus" || lp.startsWith("/modbus/")) return "modbus";
 if (rk === "dns_decoy" || m === "DNS" || lp === "/dns" || lp.startsWith("/dns/")) return "dns";
 if (rk === "smtp_decoy" || m === "SMTP" || lp === "/smtp" || lp.startsWith("/smtp/")) return "smtp";
 if (rk === "ws_decoy" || rk === "ws_upgrade_required" || m === "WEBSOCKET" || lp === "/ws" || lp.endsWith("/ws")) return "websocket";
 if (rk.startsWith("vault_") || agIsVaultPath(lp)) return "vault";
 if (rk.startsWith("consul_") || agIsConsulPath(lp)) return "consul";
 if (rk.startsWith("etcd_") || agIsEtcdPath(lp)) return "etcd";
 if (rk.startsWith("search_") || agIsSearchPath(lp)) return "search";
 if (rk.startsWith("agent_trap_") || agIsAgentTrapPath(lp)) return "agent_trap";
 if (rk.startsWith("registry_")) return "registry";
 if (rk.startsWith("container_api_")) return "container_api";
 if (agIsRegistryPath(lp)) return "registry";
 if (lp === "/_ping" || lp === "/version" || lp === "/containers/json" ||
  lp === "/containers/create" || lp.startsWith("/containers/") || lp === "/images/json" || lp.startsWith("/images/") ||
  lp === "/v2" || lp.startsWith("/v2/")) return "container_api";
 if (rk.startsWith("ai_gateway") || lp === "/v1/models" || lp === "/v1/chat/completions" ||
  lp === "/v1/files" || lp === "/api/v1/rag" || lp.startsWith("/api/v1/rag/")) return "ai_gateway";
 if (rk === "labyrinth_git" || rk === "recon_git" || lp === "/.git" || lp.startsWith("/.git/")) return "git";
 if (rk.startsWith("labyrinth_s3_") || lp === "/s3" || lp.startsWith("/s3/")) return "s3";
 if (rk.startsWith("mcp_") || lp === "/mcp" || lp.startsWith("/mcp/")) return "mcp";
 if (rk.startsWith("graphql_") || lp === "/graphql") return "graphql";
 if (rk === "" && ua.startsWith("amqp-client/")) return "amqp";
 if (rk === "" && (m === "" || m === "POST") && ua.startsWith("grpc-client/")) return "grpc";
 if (rk === "" && m === "" && ua.startsWith("mqtt-client/")) return "mqtt";
 if (rk === "" && m === "" && ua.startsWith("socks5-client/")) return "socks5";
 if (rk === "" && m === "" && ua.startsWith("mongo-client/")) return "mongodb";
 if (rk === "" && m === "" && ua.startsWith("kafka-client/")) return "kafka";
 if (rk === "" && m === "" && ua.startsWith("nats-client/")) return "nats";
 if (rk === "" && m === "" && ua.startsWith("modbus-client/")) return "modbus";
 return "http";
}

function agChannelToProtocol(ch) {
 const c = String(ch || "").toLowerCase();
 if (c === "mcp_jsonrpc") return "mcp";
 if (c === "git" || c === "git_commit") return "git";
 if (c === "object_store") return "s3";
 if (c === "mongo") return "mongodb";
 if (Object.prototype.hasOwnProperty.call(AG_PROTO_LABELS, c)) return c;
 return "http";
}

function agChannelToMITRE(ch) {
 const c = String(ch || "").toLowerCase();
 if (c === "vault" || c === "consul" || c === "etcd") return "T1555.006";
 if (c === "search" || c === "registry") return "T1530";
 if (c === "container_api") return "T1610";
 if (c === "ldap") return "T1087.002";
 if (c === "smtp") return "T1071.003";
 if (c === "dns") return "T1048.003";
 if (c === "redis" || c === "postgres" || c === "mysql" || c === "memcached" || c === "amqp" || c === "grpc" || c === "mqtt" || c === "mongodb" || c === "kafka" || c === "nats" || c === "modbus" || c === "ai_gateway" || c === "object_store") return "T1213";
 if (c === "cloud_meta") return "T1552.005";
 if (c === "env" || c === "git" || c === "git_commit" || c === "k8s_api" || c === "secret" || c === "rotate" || c === "canary") return "T1552.001";
 if (c === "openapi" || c === "mcp_jsonrpc" || c === "agent_trap") return "T1592";
 return "";
}

function agMatchMITRE(rkRaw, methodRaw, pathRaw, uaRaw, tokActionRaw, ruleRaw, extraSignals, extraPaths, summaryRaw) {
 const rk = String(rkRaw || "").toLowerCase();
 const m = String(methodRaw || "").toUpperCase();
 const ua = String(uaRaw || "").trim().toLowerCase();
 const ta = String(tokActionRaw || "").toLowerCase();
 const proto = agNormalizeProtocol({route_kind: rkRaw, method: methodRaw, path: pathRaw, user_agent: uaRaw});
 const isLegacyContainerAPI = rk.startsWith("container_api_");
 const paths = [];
 if (pathRaw) paths.push(agStripQueryLower(pathRaw));
 for (const ep of (extraPaths || [])) { if (ep) paths.push(agStripQueryLower(ep)); }
 const rules = [];
 if (ruleRaw) rules.push(String(ruleRaw).toLowerCase());
 for (const r of (extraSignals || [])) { if (r) rules.push(String(r).toLowerCase()); }
 const hasRule = (...targets) => rules.find(r => targets.includes(r)) || "";
 const hits = [];

 if (hasRule("recon_lure_hit") || rk.startsWith("recon_") || rk.startsWith("labyrinth_") || rk.startsWith("catch_all") || rk.startsWith("decoy_") || rk.startsWith("agent_trap_") ||
  paths.some(p => ["/.env", "/robots.txt", "/sitemap.xml", "/openapi.json", "/swagger.json", "/actuator"].includes(p) || p.startsWith("/actuator/") || agIsAgentTrapPath(p))) {
  hits.push("T1595");
 }
 if (["recon_env", "recon_git", "labyrinth_git", "labyrinth_s3_object", "k8s_secrets"].includes(rk) || rk.startsWith("secret_") ||
  paths.some(p => p === "/.env" || p === "/.git" || p.startsWith("/.git/") || p === "/api/v1/secrets" || p.startsWith("/api/v1/secrets/") ||
   p.includes("kubeconfig") || p.includes("iam-keys") || p.includes("terraform.tfstate"))) {
  hits.push("T1552.001");
 }
 if (rk.startsWith("cloud_meta_") || paths.some(p => p.startsWith("/latest/meta-data") || p === "/socks5/imds" || p.startsWith("/socks5/imds/"))) hits.push("T1552.005");
 if (hasRule("honeytoken_redeemed", "multi_worker_correlation", "stateful_chain_pivot") || ta === "redeemed" || rk === "auth_login" || rk === "auth_exchange") {
  hits.push("T1078");
 }
 if (rk === "ssh_decoy" || m === "SSH" || paths.some(p => p === "/ssh" || p.startsWith("/ssh/"))) hits.push("T1021.004");
 if (rk === "dns_decoy" || m === "DNS" || paths.some(p => p === "/dns" || p.startsWith("/dns/"))) hits.push("T1048.003");
 if (rk === "labyrinth_git" || rk.startsWith("labyrinth_s3_") || rk === "redis_decoy" || rk === "pg_decoy" || rk === "mysql_decoy" ||
  rk === "memcached_decoy" || rk === "amqp_decoy" || rk === "grpc_decoy" || rk === "mqtt_decoy" || rk === "mongo_decoy" || rk === "kafka_decoy" || rk === "nats_decoy" || rk === "modbus_decoy" || rk.startsWith("registry_") || rk.startsWith("ai_gateway") || ["REDIS", "POSTGRES", "MYSQL", "MEMCACHED", "AMQP", "GRPC", "MQTT", "MONGODB", "KAFKA", "NATS", "MODBUS"].includes(m) ||
  paths.some(p => p === "/s3" || p.startsWith("/s3/") || p === "/mysql" || p.startsWith("/mysql/") || p === "/memcached" || p.startsWith("/memcached/") ||
   p === "/amqp" || p.startsWith("/amqp/") || p === "/grpc" || p.startsWith("/grpc/") || p === "/mqtt" || p.startsWith("/mqtt/") ||
   p === "/mongo" || p.startsWith("/mongo/") || p === "/mongodb" || p.startsWith("/mongodb/") || p === "/kafka" || p.startsWith("/kafka/") ||
   p === "/nats" || p.startsWith("/nats/") || p === "/modbus" || p.startsWith("/modbus/") || (!isLegacyContainerAPI && agIsRegistryPath(p)) ||
   p === "/v1/models" || p === "/v1/chat/completions" || p === "/v1/files" || p === "/api/v1/rag" || p.startsWith("/api/v1/rag/")) ||
  (proto === "amqp" && ua.startsWith("amqp-client/")) ||
  (proto === "grpc" && ua.startsWith("grpc-client/")) ||
  (proto === "mqtt" && ua.startsWith("mqtt-client/")) ||
  (proto === "mongodb" && ua.startsWith("mongo-client/")) ||
  (proto === "kafka" && ua.startsWith("kafka-client/")) ||
  (proto === "nats" && ua.startsWith("nats-client/")) ||
  (proto === "modbus" && ua.startsWith("modbus-client/"))) {
  hits.push("T1213");
 }
 if (hasRule("exploit_probe_captured") || rk === "mcp_probe" || rk === "graphql_probe" || rk.startsWith("catch_all") || rk === "decoy_actuator" || ta === "invalid" ||
  paths.some(p => p === "/modbus/write" || p.startsWith("/modbus/write/"))) {
  hits.push("T1190");
 }
 if (["recon_openapi", "mcp_initialize", "mcp_tools_list", "graphql_introspection", "ai_gateway_models"].includes(rk) ||
  rk.startsWith("service_") || rk.startsWith("node_") || rk.startsWith("agent_trap_") ||
  paths.some(p => ["/openapi.json", "/swagger.json", "/mcp", "/graphql", "/v1/models", "/modbus/device-id"].includes(p) ||
   p.startsWith("/mcp/") || p.startsWith("/api/v1/services") || p.startsWith("/api/v1/nodes/") || p.startsWith("/modbus/device-id/") || agIsAgentTrapPath(p))) {
  hits.push("T1592");
 }
 if (rk === "smtp_decoy" || m === "SMTP" || paths.some(p => p === "/smtp" || p.startsWith("/smtp/"))) hits.push("T1071.003");
 if (!rk.startsWith("registry_") && (rk.startsWith("container_api_") || String(summaryRaw || "").toLowerCase().includes("container_escape_attempt") ||
  paths.some(p => p === "container_escape_attempt" || p === "/containers/create" || p === "/containers/json" || p === "/images/json" || ((p === "/v2" || p.startsWith("/v2/")) && !agIsRegistryPath(p))))) {
  hits.push("T1610");
 }
 if (rk === "ldap_decoy" || m === "LDAP" || paths.some(p => p === "/ldap" || p.startsWith("/ldap/"))) hits.push("T1087.002");
 if (rk.startsWith("vault_") || rk.startsWith("consul_") || rk.startsWith("etcd_") ||
  paths.some(p => agIsVaultPath(p) || agIsConsulPath(p) || agIsEtcdPath(p))) {
  hits.push("T1555.006");
 }
 if (rk.startsWith("search_") || rk.startsWith("registry_") || paths.some(p => agIsSearchPath(p) || (!isLegacyContainerAPI && agIsRegistryPath(p)))) {
  hits.push("T1530");
 }
 return hits;
}

// Offline client-side 5-layer graph projection for ARTEX 16-step replay frames.
function buildAttackGraphFromSnapshotJS(snap, campaignFilter) {
 const campMap = new Map();
 for (const c of (snap?.recent || [])) { if (c.id) campMap.set(c.id, c); }
 for (const c of (snap?.active || [])) { if (c.id) campMap.set(c.id, c); }
 for (const ev of (snap?.events || [])) { if (ev.campaign_id && !campMap.has(ev.campaign_id)) campMap.set(ev.campaign_id, {id: ev.campaign_id, state: "observed", workers: [], tokens: []}); }
 const allCampaigns = [...campMap.keys()].sort();
 const selectedCIDs = allCampaigns.filter(cid => !campaignFilter || cid === campaignFilter);
 const selectedSet = new Set(selectedCIDs);
 if (!selectedCIDs.length) {
  return {
   schema_version: "ouroboros-graph-v1",
   generated_at: snap?.at || "",
   meta: {node_count: 0, edge_count: 0, max_nodes: 128, truncated: false, campaign_count: 0, cross_worker_edges: 0, campaign_filter: campaignFilter || "", revision: "offline-replay"},
   campaigns: allCampaigns,
   nodes: [],
   edges: []
  };
 }

 const workers = new Map(), protos = new Map(), channels = new Map(), mitres = new Map(), verdicts = new Map(), edges = new Map();
 const campSev = new Map(), campTier = new Map(), campChans = new Map(), campProtos = new Map(), tokenByID = new Map();

 const addEdge = (src, dst, kind, label, weight, cross) => {
  if (!src || !dst || src === dst) return;
  const k = src + "|" + dst + "|" + kind;
  const prev = edges.get(k);
  if (prev) {
   prev.weight += Math.max(1, weight || 1);
   if (cross) { prev.cross_worker = true; if (label) prev.label = label; }
   return;
  }
  edges.set(k, {id: "e:" + src + "->" + dst + ":" + kind, source: src, target: dst, kind, label: label || kind, weight: Math.max(1, weight || 1), cross_worker: !!cross});
 };
 const ensureWorker = (cid, wid, ip, ua, corrVia) => {
  if (!cid || !wid) return null;
  const id = "worker:" + cid + ":" + wid;
  let w = workers.get(id);
  if (!w) {
   w = {id, cid, wid, ip: ip || "", ua: ua || "", requests: 0, correlatedVia: "", sev: "low", cross: false, protos: new Set()};
   workers.set(id, w);
  }
  if (!w.ip && ip) w.ip = ip;
  if (!w.ua && ua) w.ua = ua;
  if (corrVia) { w.correlatedVia = corrVia; w.cross = true; w.sev = "critical"; }
  return w;
 };
 const ensureProto = (proto, cid, wid, rk, sev) => {
  const p = proto || "http";
  let acc = protos.get(p);
  if (!acc) { acc = {proto: p, count: 0, sev: "low", camps: new Set(), workers: new Set(), routes: new Set()}; protos.set(p, acc); }
  acc.sev = agMaxSev(acc.sev, sev);
  if (cid) { acc.camps.add(cid); if (!campProtos.has(cid)) campProtos.set(cid, new Set()); campProtos.get(cid).add(p); }
  if (wid) acc.workers.add(cid + ":" + wid);
  if (rk) acc.routes.add(rk);
  return acc;
 };
 const ensureChan = (ch, cid, tokID, sev) => {
  const name = ch || "unknown";
  let acc = channels.get(name);
  if (!acc) { acc = {ch: name, issued: 0, redeemed: 0, cross: 0, sev: "low", camps: new Set(), tokens: new Set()}; channels.set(name, acc); }
  acc.sev = agMaxSev(acc.sev, sev);
  if (cid) { acc.camps.add(cid); if (!campChans.has(cid)) campChans.set(cid, new Set()); campChans.get(cid).add(name); }
  if (tokID) acc.tokens.add(tokID);
  return acc;
 };
 const recMITRE = (techID, cid, sev) => {
  const spec = AG_MITRE_CATALOG[techID];
  if (!spec) return;
  let m = mitres.get(techID);
  if (!m) { m = {spec, count: 0, sev: "low", camps: new Set()}; mitres.set(techID, m); }
  m.count++;
  m.sev = agMaxSev(m.sev, sev);
  if (cid) m.camps.add(cid);
 };

 for (const cid of selectedCIDs) {
  const c = campMap.get(cid);
  let sev = "low", tier = "L1";
  if ((c.correlations || 0) > 0 || (c.depth || 0) >= 4 || (c.cycles || 0) > 0) { sev = "critical"; tier = "L4"; }
  else if ((c.depth || 0) > 0 || (c.mutations || 0) > 0) { sev = "high"; tier = "L3"; }
  else if ((c.tokens_redeemed || 0) > 0) { sev = "medium"; tier = "L3"; }
  else if ((c.probes || 0) > 0) { sev = "medium"; tier = "L2"; }
  campSev.set(cid, sev);
  campTier.set(cid, tier);

  for (const ws of (c.workers || [])) {
   const w = ensureWorker(cid, ws.id, ws.ip, ws.user_agent, ws.correlated_via);
   if (w) w.requests = Math.max(w.requests, ws.requests || 0);
  }
  for (const tok of (c.tokens || [])) {
   if (tok.token_id) tokenByID.set(tok.token_id, {cid, tok});
   const ch = tok.channel || "unknown";
   const isCross = !!(tok.origin_worker_id && tok.last_redeemer && tok.origin_worker_id !== tok.last_redeemer);
   const chSev = isCross ? "critical" : (tok.redeemed_count > 0 ? "medium" : "low");
   const chAcc = ensureChan(ch, cid, tok.token_id, chSev);
   chAcc.issued++;
   chAcc.redeemed += tok.redeemed_count || 0;
   if (isCross) chAcc.cross += Math.max(1, tok.redeemed_count || 1);
   if (tok.origin_worker_id) {
    const ow = ensureWorker(cid, tok.origin_worker_id, "", "", "");
    if (isCross && ow) { ow.cross = true; ow.sev = "critical"; }
   }
   if (tok.last_redeemer) {
    const rw = ensureWorker(cid, tok.last_redeemer, "", "", "");
    if (isCross && rw) { rw.cross = true; rw.sev = "critical"; }
   }
   const iproto = agChannelToProtocol(ch);
   const pAcc = ensureProto(iproto, cid, tok.origin_worker_id, "", chSev);
   if (pAcc.count === 0) pAcc.count = 1;
   addEdge("protocol:" + iproto, "channel:" + ch, "token_issued", "issue", 1, false);
   if (isCross) {
    addEdge("worker:" + cid + ":" + tok.origin_worker_id, "worker:" + cid + ":" + tok.last_redeemer, "cross_worker_relay", "relay:" + ch, Math.max(1, tok.redeemed_count || 1), true);
    addEdge("worker:" + cid + ":" + tok.last_redeemer, "channel:" + ch, "cross_worker_redeem", "cross-worker", Math.max(1, tok.redeemed_count || 1), true);
   }
   if ((tok.redeemed_count || 0) > 0) {
    recMITRE("T1078", cid, isCross ? "critical" : "medium");
    addEdge("channel:" + ch, "mitre:T1078", "channel_mitre", "redeem", Math.max(1, tok.redeemed_count || 1), false);
   }
   const cm = agChannelToMITRE(ch);
   if (cm) { recMITRE(cm, cid, chSev); addEdge("channel:" + ch, "mitre:" + cm, "channel_mitre", "channel", 1, false); }
  }
 }

 for (const sig of (snap?.signals?.items || [])) {
  if (!selectedSet.has(sig.campaign_id)) continue;
  const cid = sig.campaign_id;
  const sSev = sig.severity || ruleDefs[sig.rule]?.sev || "low";
  campSev.set(cid, agMaxSev(campSev.get(cid), sSev));
  campTier.set(cid, agMaxTier(campTier.get(cid), agRuleTier(sig.rule)));
  if (sig.worker_id) {
   const w = ensureWorker(cid, sig.worker_id, sig.ip, "", "");
   if (w) w.sev = agMaxSev(w.sev, sSev);
  }
  if (sig.rule === "multi_worker_correlation") {
   let ow = "", rw = "";
   for (const ep of (sig.evidence || [])) {
    if (ep.action === "honeytoken_issued" && ep.worker_id) ow = ep.worker_id;
    if (ep.action === "honeytoken_redeemed" && ep.worker_id) rw = ep.worker_id;
   }
   if (!rw) rw = sig.worker_id || "";
   if (ow && rw && ow !== rw) {
    const oAcc = ensureWorker(cid, ow, "", "", "");
    const rAcc = ensureWorker(cid, rw, sig.ip, "", sig.honeytoken_id);
    if (oAcc) { oAcc.cross = true; oAcc.sev = "critical"; }
    if (rAcc) { rAcc.cross = true; rAcc.sev = "critical"; }
    const ch = tokenByID.get(sig.honeytoken_id)?.tok?.channel || "";
    addEdge("worker:" + cid + ":" + ow, "worker:" + cid + ":" + rw, "cross_worker_relay", ch ? ("relay:" + ch) : "relay", 1, true);
    if (ch) addEdge("worker:" + cid + ":" + rw, "channel:" + ch, "cross_worker_redeem", "cross-worker", 1, true);
   }
  }
  for (const t of agMatchMITRE("", "", "", "", "", sig.rule, null, (sig.evidence || []).map(ep => ep.object), sig.summary)) {
   recMITRE(t, cid, sSev);
  }
 }

 for (const ev of (snap?.events || [])) {
  if (!selectedSet.has(ev.campaign_id)) continue;
  const cid = ev.campaign_id;
  let evSev = "low";
  for (const r of (ev.signals || [])) {
   evSev = agMaxSev(evSev, ruleDefs[r]?.sev || "low");
   campSev.set(cid, agMaxSev(campSev.get(cid), ruleDefs[r]?.sev || "low"));
   campTier.set(cid, agMaxTier(campTier.get(cid), agRuleTier(r)));
  }
  if (ev.token_action === "redeemed" || ev.token_action === "invalid") evSev = agMaxSev(evSev, "medium");
  const proto = agNormalizeProtocol(ev);
  const w = ensureWorker(cid, ev.worker_id, ev.ip, ev.user_agent, "");
  if (w) { w.sev = agMaxSev(w.sev, evSev); w.protos.add(proto); if (w.requests === 0) w.requests = 1; }
  const pAcc = ensureProto(proto, cid, ev.worker_id, ev.route_kind, evSev);
  pAcc.count++;
  if (ev.worker_id) addEdge("worker:" + cid + ":" + ev.worker_id, "protocol:" + proto, "worker_protocol", proto, 1, false);
  if (ev.honeytoken_id && (ev.token_action === "issued" || ev.token_action === "redeemed")) {
   const ti = tokenByID.get(ev.honeytoken_id);
   const ch = ti?.tok?.channel || (proto === "mcp" ? "mcp_jsonrpc" : proto === "s3" ? "object_store" : proto === "http" ? "exchange" : proto);
   const isCross = ev.token_action === "redeemed" && (
    (ti?.tok?.origin_worker_id && ev.worker_id && ti.tok.origin_worker_id !== ev.worker_id) ||
    (ev.signals || []).includes("multi_worker_correlation")
   );
   ensureChan(ch, cid, ev.honeytoken_id, isCross ? "critical" : evSev);
   if (ev.token_action === "issued") addEdge("protocol:" + proto, "channel:" + ch, "token_issued", "issue", 1, false);
   else {
    addEdge("protocol:" + proto, "channel:" + ch, "token_redeemed", isCross ? "cross-redeem" : "redeem", 1, isCross);
    if (isCross && ev.worker_id) {
     addEdge("worker:" + cid + ":" + ev.worker_id, "channel:" + ch, "cross_worker_redeem", "cross-worker", 1, true);
     if (ti?.tok?.origin_worker_id && ti.tok.origin_worker_id !== ev.worker_id) {
      addEdge("worker:" + cid + ":" + ti.tok.origin_worker_id, "worker:" + cid + ":" + ev.worker_id, "cross_worker_relay", "relay:" + ch, 1, true);
     }
    }
   }
  }
  for (const t of agMatchMITRE(ev.route_kind, ev.method, ev.path, ev.user_agent, ev.token_action, "", ev.signals, null, "")) {
   recMITRE(t, cid, evSev);
   addEdge("protocol:" + proto, "mitre:" + t, "protocol_mitre", t, 1, false);
  }
 }

 for (const cid of selectedCIDs) {
  const c = campMap.get(cid);
  const tier = campTier.get(cid) || "L1";
  let v = verdicts.get(tier);
  if (!v) { v = {tier, action: agTierAction(tier), sev: agTierSev(tier), camps: new Set(), maxDepth: 0, corrs: 0}; verdicts.set(tier, v); }
  v.camps.add(cid);
  v.maxDepth = Math.max(v.maxDepth, c.depth || 0);
  v.corrs += c.correlations || 0;
  for (const w of workers.values()) {
   if (w.cid !== cid) continue;
   addEdge("campaign:" + cid, w.id, "campaign_worker", w.correlatedVia ? "correlated" : "worker", Math.max(1, w.requests), false);
  }
  const chans = campChans.get(cid);
  const prts = campProtos.get(cid);
  if (chans && chans.size) { for (const ch of chans) addEdge("channel:" + ch, "verdict:" + tier, "verdict_escalation", tier, 1, false); }
  else if (prts && prts.size) { for (const p of prts) addEdge("protocol:" + p, "verdict:" + tier, "verdict_escalation", tier, 1, false); }
  else addEdge("campaign:" + cid, "verdict:" + tier, "verdict_escalation", tier, 1, false);
 }

 const nodes = [];
 const singleOf = s => s.size === 1 ? [...s][0] : "";
 for (const cid of selectedCIDs) {
  const c = campMap.get(cid);
  const tier = campTier.get(cid) || "L1";
  const wCt = Math.max(c.worker_count || 0, [...workers.values()].filter(w => w.cid === cid).length);
  nodes.push({
   id: "campaign:" + cid, layer: 0, kind: "campaign", label: cid,
   sub_label: (c.state || "active") + " · " + wCt + "W · d" + (c.depth || 0),
   severity: campSev.get(cid) || "low", campaign_id: cid, count: Math.max(1, c.steps || 1),
   attributes: {
    campaign_id: cid, state: c.state || "active", depth: String(c.depth || 0),
    cycles: String(c.cycles || 0), workers: String(wCt), correlations: String(c.correlations || 0),
    tokens_issued: String(c.tokens_issued || 0), tokens_redeemed: String(c.tokens_redeemed || 0),
    recommended_tier: tier, action: agTierAction(tier)
   }
  });
 }
 for (const w of workers.values()) {
  nodes.push({
   id: w.id, layer: 1, kind: "worker", label: w.wid,
   sub_label: (w.ip || "unknown") + (w.cross ? " · x-worker" : ""),
   severity: w.sev, campaign_id: w.cid, count: Math.max(1, w.requests),
   attributes: {
    worker_id: w.wid, campaign_id: w.cid, ip: w.ip || "", requests: String(Math.max(1, w.requests)),
    cross_worker: String(w.cross), ...(w.ua ? {user_agent: w.ua} : {}),
    ...(w.correlatedVia ? {correlated_via: w.correlatedVia} : {}),
    ...(w.protos.size ? {protocols: [...w.protos].sort().join(", ")} : {})
   }
  });
 }
 for (const p of protos.values()) {
  nodes.push({
   id: "protocol:" + p.proto, layer: 2, kind: "protocol", label: AG_PROTO_LABELS[p.proto] || p.proto,
   sub_label: p.proto + " · " + Math.max(1, p.count) + " ev",
   severity: p.sev, campaign_id: singleOf(p.camps), count: Math.max(1, p.count),
   attributes: {
    protocol: p.proto, events: String(Math.max(1, p.count)), workers: String(p.workers.size),
    campaigns: [...p.camps].sort().join(", "),
    ...(p.routes.size ? {routes: [...p.routes].sort().slice(0, 6).join(", ")} : {})
   }
  });
 }
 for (const ch of channels.values()) {
  nodes.push({
   id: "channel:" + ch.ch, layer: 3, kind: "channel", label: ch.ch,
   sub_label: "iss " + ch.issued + " · red " + ch.redeemed + (ch.cross > 0 ? " · x-worker" : ""),
   severity: ch.sev, campaign_id: singleOf(ch.camps), count: Math.max(1, ch.issued + ch.redeemed),
   attributes: {
    channel: ch.ch, tokens_issued: String(ch.issued), tokens_redeemed: String(ch.redeemed),
    cross_worker_redemptions: String(ch.cross), campaigns: [...ch.camps].sort().join(", ")
   }
  });
 }
 for (const m of mitres.values()) {
  nodes.push({
   id: "mitre:" + m.spec.id, layer: 4, kind: "mitre", label: m.spec.id,
   sub_label: m.spec.short, severity: m.sev, campaign_id: singleOf(m.camps), count: Math.max(1, m.count),
   attributes: {
    technique_id: m.spec.id, name: m.spec.name, tactic: m.spec.tactic,
    matches: String(Math.max(1, m.count)), campaigns: [...m.camps].sort().join(", ")
   }
  });
 }
 for (const v of verdicts.values()) {
  nodes.push({
   id: "verdict:" + v.tier, layer: 4, kind: "verdict", label: v.tier + " · " + v.action,
   sub_label: v.camps.size + " campaign(s)", severity: v.sev, campaign_id: singleOf(v.camps), count: Math.max(1, v.camps.size),
   attributes: {
    tier: v.tier, action: v.action, campaigns: [...v.camps].sort().join(", "),
    max_depth: String(v.maxDepth), correlations: String(v.corrs)
   }
  });
 }
 nodes.sort((a, b) => (a.layer - b.layer) || a.kind.localeCompare(b.kind) || a.id.localeCompare(b.id));
 const nodeIDs = new Set(nodes.map(n => n.id));
 const finalEdges = [...edges.values()]
  .filter(e => nodeIDs.has(e.source) && nodeIDs.has(e.target))
  .sort((a, b) => a.source.localeCompare(b.source) || a.target.localeCompare(b.target) || a.kind.localeCompare(b.kind) || a.id.localeCompare(b.id));
 const crossCnt = finalEdges.filter(e => e.cross_worker).length;
 return {
  schema_version: "ouroboros-graph-v1",
  generated_at: snap?.at || "",
  meta: {
   node_count: nodes.length, edge_count: finalEdges.length, max_nodes: 128,
   truncated: false, campaign_count: selectedCIDs.length, cross_worker_edges: crossCnt,
   campaign_filter: campaignFilter || "", revision: "offline-replay"
  },
  campaigns: allCampaigns,
  nodes,
  edges: finalEdges
 };
}

function syncGraphCampaignOptions(campaignsList) {
 const sel = by("agCampaign");
 if (!sel) return;
 const opts = [agEl("option", "", "全部战役")];
 opts[0].value = "";
 for (const cid of (campaignsList || [])) {
  const o = agEl("option", "", cid);
  o.value = cid;
  opts.push(o);
 }
 if (graphFilter && !(campaignsList || []).includes(graphFilter)) {
  const extra = agEl("option", "", graphFilter + " (无数据)");
  extra.value = graphFilter;
  opts.push(extra);
 }
 sel.replaceChildren(...opts);
 sel.value = graphFilter;
}

function selectGraphNode(nodeID) {
 graphSelectedID = nodeID || "";
 updateGraphHighlight();
 renderGraphDetailDrawer();
}

function updateGraphHighlight() {
 const g = agRenderedGraph;
 if (!g) return;
 const selID = graphSelectedID;
 if (!selID || !agNodeEls.has(selID)) {
  for (const [id, info] of agNodeEls.entries()) {
   info.el.setAttribute("class", "agNode agSev-" + info.sev);
   info.el.setAttribute("aria-pressed", "false");
  }
  for (const item of agEdgeEls) {
   item.el.setAttribute("class", item.edge.cross_worker ? "agEdge agEdgeCross" : "agEdge");
  }
  return;
 }
 const neighbors = new Set([selID]);
 for (const item of agEdgeEls) {
  if (item.edge.source === selID || item.edge.target === selID) {
   neighbors.add(item.edge.source);
   neighbors.add(item.edge.target);
  }
 }
 for (const [id, info] of agNodeEls.entries()) {
  let cls = "agNode agSev-" + info.sev;
  if (id === selID) cls += " agSelected";
  else if (neighbors.has(id)) cls += " agHighlight";
  else cls += " agDimmed";
  info.el.setAttribute("class", cls);
  info.el.setAttribute("aria-pressed", String(id === selID));
 }
 for (const item of agEdgeEls) {
  let cls = item.edge.cross_worker ? "agEdge agEdgeCross" : "agEdge";
  if (item.edge.source === selID || item.edge.target === selID) cls += " agEdgeHighlight";
  else cls += " agEdgeDimmed";
  item.el.setAttribute("class", cls);
 }
}

function renderGraphDetailDrawer() {
 const titleEl = by("agDetailTitle");
 const subEl = by("agDetailSub");
 const badgeEl = by("agDetailBadge");
 const bodyEl = by("agDetailBody");
 const g = agRenderedGraph;
 const node = g?.nodes?.find(n => n.id === graphSelectedID) || null;
 if (!node) {
  titleEl.textContent = "节点详情";
  subEl.textContent = "点击或按 Enter/Space 选中画布节点";
  badgeEl.textContent = "未选中";
  badgeEl.className = "pill low";
  const hint = agEl("div", "agDetailHint",
   "5 层泳道从左至右依次展示：战役 (Campaign) → 并发 Worker → 诱饵协议面 (Protocols) → HoneyToken 通道 (Channels) → MITRE ATT&CK / L1–L4 裁决。猩红虚线标示跨 Worker 令牌回兑与接力路径。");
  bodyEl.replaceChildren(hint);
  return;
 }

 const sev = node.severity || "low";
 titleEl.textContent = node.label;
 subEl.textContent = (AG_KIND_NAMES[node.kind] || node.kind) + (node.sub_label ? " · " + node.sub_label : "");
 badgeEl.textContent = sevLabels[sev] || sev;
 badgeEl.className = "pill " + (sevLabels[sev] ? sev : "low");

 const frag = document.createDocumentFragment();
 const attrList = agEl("div", "agAttrList");
 const basePairs = [
  ["节点 ID", node.id],
  ["层级 / 类型", "L" + String(node.layer) + " · " + String(node.kind)],
  ["命中计数", num(node.count || 0)]
 ];
 if (node.campaign_id) basePairs.push(["所属战役", node.campaign_id]);
 const extraKeys = Object.keys(node.attributes || {}).sort();
 for (const k of extraKeys) {
  basePairs.push([k, String(node.attributes[k])]);
 }
 for (const [k, v] of basePairs) {
  const row = agEl("div", "agAttrRow");
  row.append(agEl("span", "agAttrKey", k), agEl("span", "agAttrVal", v));
  attrList.append(row);
 }
 frag.append(attrList);

 const nodeByID = new Map((g.nodes || []).map(n => [n.id, n]));
 const incoming = (g.edges || []).filter(e => e.target === node.id);
 const outgoing = (g.edges || []).filter(e => e.source === node.id);

 const buildAdjBlock = (heading, edgeList, isOut) => {
  if (!edgeList.length) return;
  const sec = agEl("div", "agAdjSection");
  sec.append(agEl("h4", "", heading + " (" + edgeList.length + ")"));
  const list = agEl("div", "agAdjList");
  for (const edge of edgeList) {
   const peerID = isOut ? edge.target : edge.source;
   const peer = nodeByID.get(peerID);
   if (!peer) continue;
   const btn = agEl("button", edge.cross_worker ? "agAdjBtn agAdjBtnCross" : "agAdjBtn");
   btn.type = "button";
   const arrow = isOut ? "→ " : "← ";
   const main = agEl("span", "agAdjMain", arrow + peer.label);
   const tagText = (edge.cross_worker ? "跨 Worker · " : "") + (edge.label || edge.kind) + " ×" + num(edge.weight || 1);
   const tag = agEl("span", edge.cross_worker ? "agAdjTag agAdjTagCross" : "agAdjTag", tagText);
   btn.append(main, tag);
   btn.addEventListener("click", () => selectGraphNode(peer.id));
   list.append(btn);
  }
  sec.append(list);
  frag.append(sec);
 };

 buildAdjBlock("上游来源边", incoming, false);
 buildAdjBlock("下游指向边", outgoing, true);

 if (node.campaign_id) {
  const jumpBtn = agEl("button", "secondary agActionBtn", "跳转到战役态势 (" + node.campaign_id + ") →");
  jumpBtn.type = "button";
  jumpBtn.addEventListener("click", () => {
   stop();
   selected = node.campaign_id;
   by("lookup").value = "";
   by("scope").value = "one";
   navigate("overview");
  });
  frag.append(jumpBtn);
 }

 bodyEl.replaceChildren(frag);
}

function renderAttackGraph(g) {
 agRenderedGraph = g;
 const svg = by("attackGraphSvg");
 const lanesG = by("agLanes");
 const edgesG = by("agEdges");
 const nodesG = by("agNodes");
 const emptyEl = by("agEmpty");
 const metaEl = by("agMeta");
 if (!svg || !lanesG || !edgesG || !nodesG) return;

 syncGraphCampaignOptions(g?.campaigns || []);

 const nodes = g?.nodes || [];
 const edges = g?.edges || [];
 const meta = g?.meta || {};
 const modeTag = mode === "demo" ? "ARTEX 16 步离线投影" : "实时 /control/attack-graph";
 metaEl.textContent = modeTag + " · " + num(meta.node_count || nodes.length) + " 节点 · " +
  num(meta.edge_count || edges.length) + " 条边 · 跨 Worker 回兑 " + num(meta.cross_worker_edges || 0) + " 条" +
  (meta.truncated ? "（已按上限截断至 " + num(meta.max_nodes || 128) + " 节点）" : "");

 if (!nodes.length) {
  lanesG.replaceChildren();
  edgesG.replaceChildren();
  nodesG.replaceChildren();
  agNodeEls.clear();
  agEdgeEls = [];
  svg.hidden = true;
  emptyEl.hidden = false;
  const b = agEl("b", "", "当前筛选条件下暂无拓扑节点");
  const p = agEl("span", "", graphFilter ? "尝试切换为「全部战役」或等待新流量命中诱饵面。" : "对诱饵面发起请求或播放 ARTEX 剧本后，5 层攻击图谱将实时呈现。");
  emptyEl.replaceChildren(b, p);
  graphSelectedID = "";
  renderGraphDetailDrawer();
  return;
 }

 svg.hidden = false;
 emptyEl.hidden = true;

 const byLayer = [[], [], [], [], []];
 for (const n of nodes) {
  const idx = Math.max(0, Math.min(4, Number(n.layer || 0)));
  byLayer[idx].push(n);
 }
 // Keep verdict nodes cleanly at top of Layer 4 above MITRE techniques.
 byLayer[4].sort((a, b) => {
  const ka = a.kind === "verdict" ? 0 : 1;
  const kb = b.kind === "verdict" ? 0 : 1;
  if (ka !== kb) return ka - kb;
  return agSevRank(b.severity) - agSevRank(a.severity) || a.id.localeCompare(b.id);
 });

 const padX = 20, laneW = 204, laneGap = 15, nodeW = 180, nodeH = 56, stepY = 72, topY = 64;
 const maxPerLane = Math.max(1, ...byLayer.map(col => col.length));
 const canvasH = Math.max(540, topY + maxPerLane * stepY + 24);
 svg.setAttribute("viewBox", "0 0 1120 " + canvasH);

 const laneFrag = document.createDocumentFragment();
 const pos = new Map();
 for (let col = 0; col < 5; col++) {
  const lx = padX + col * (laneW + laneGap);
  const colNodes = byLayer[col];
  const laneBg = agSvgEl("rect", {x: lx, y: 12, width: laneW, height: canvasH - 24, rx: 10, class: "agLaneBg"});
  const laneHead = agSvgEl("rect", {x: lx, y: 12, width: laneW, height: 34, rx: 10, class: "agLaneHead"});
  const laneTitle = agSvgEl("text", {x: lx + 12, y: 33, class: "agLaneTitle"});
  laneTitle.textContent = AG_LANE_DEFS[col].title;
  const laneCount = agSvgEl("text", {x: lx + laneW - 12, y: 33, "text-anchor": "end", class: "agLaneCount"});
  laneCount.textContent = String(colNodes.length);
  laneFrag.append(laneBg, laneHead, laneTitle, laneCount);

  for (let row = 0; row < colNodes.length; row++) {
   const n = colNodes[row];
   pos.set(n.id, {x: lx + 12, y: topY + row * stepY, layer: col});
  }
 }
 lanesG.replaceChildren(laneFrag);

 const edgeFrag = document.createDocumentFragment();
 agEdgeEls = [];
 for (const edge of edges) {
  const sp = pos.get(edge.source);
  const dp = pos.get(edge.target);
  if (!sp || !dp) continue;
  let d = "";
  if (sp.layer === dp.layer) {
   const x1 = sp.x + nodeW, y1 = sp.y + nodeH * 0.68;
   const x2 = dp.x + nodeW, y2 = dp.y + nodeH * 0.32;
   const bow = Math.min(68, 28 + Math.abs(y2 - y1) * 0.25);
   d = "M " + x1 + " " + y1 + " C " + (x1 + bow) + " " + y1 + ", " + (x2 + bow) + " " + y2 + ", " + x2 + " " + y2;
  } else if (sp.layer < dp.layer) {
   const x1 = sp.x + nodeW, y1 = sp.y + nodeH / 2;
   const x2 = dp.x, y2 = dp.y + nodeH / 2;
   const dx = Math.max(34, (x2 - x1) * 0.46);
   const span = dp.layer - sp.layer;
   const arc = span > 1 ? -26 : 0;
   d = "M " + x1 + " " + y1 + " C " + (x1 + dx) + " " + (y1 + arc) + ", " + (x2 - dx) + " " + (y2 + arc) + ", " + x2 + " " + y2;
  } else {
   const x1 = sp.x, y1 = sp.y + nodeH / 2;
   const x2 = dp.x + nodeW, y2 = dp.y + nodeH / 2;
   const dx = Math.max(34, (x1 - x2) * 0.46);
   d = "M " + x1 + " " + y1 + " C " + (x1 - dx) + " " + y1 + ", " + (x2 + dx) + " " + y2 + ", " + x2 + " " + y2;
  }
  const attrs = {
   d,
   class: edge.cross_worker ? "agEdge agEdgeCross" : "agEdge",
   "marker-end": edge.cross_worker ? "url(#agArrowCross)" : "url(#agArrow)"
  };
  if (edge.cross_worker) attrs["stroke-dasharray"] = "6 4";
  const path = agSvgEl("path", attrs);
  const titleEl = agSvgEl("title");
  titleEl.textContent = edge.source + " → " + edge.target + " [" + (edge.label || edge.kind) + ", ×" + (edge.weight || 1) + (edge.cross_worker ? ", cross-worker" : "") + "]";
  path.append(titleEl);
  edgeFrag.append(path);
  agEdgeEls.push({edge, el: path});
 }
 edgesG.replaceChildren(edgeFrag);

 const nodeFrag = document.createDocumentFragment();
 agNodeEls.clear();
 for (const n of nodes) {
  const p = pos.get(n.id);
  if (!p) continue;
  const sev = sevLabels[n.severity] ? n.severity : "low";
  const gEl = agSvgEl("g", {
   class: "agNode agSev-" + sev,
   transform: "translate(" + p.x + "," + p.y + ")",
   tabindex: "0",
   role: "button",
   "aria-pressed": "false",
   "aria-label": n.label + " " + (n.sub_label || "")
  });
  const rect = agSvgEl("rect", {x: 0, y: 0, width: nodeW, height: nodeH, rx: 9, class: "agNodeRect"});
  const strip = agSvgEl("rect", {x: 6, y: 7, width: 5, height: nodeH - 14, rx: 2.5, class: "agNodeStrip"});
  const lbl = agSvgEl("text", {x: 18, y: 24, class: "agNodeLabel"});
  lbl.textContent = agTrunc(n.label, 16);
  const sub = agSvgEl("text", {x: 18, y: 42, class: "agNodeSub"});
  sub.textContent = agTrunc(n.sub_label || n.kind, 22);
  const countStr = String(n.count || 1);
  const pillW = Math.max(24, countStr.length * 7 + 10);
  const pillBg = agSvgEl("rect", {x: nodeW - pillW - 8, y: 10, width: pillW, height: 18, rx: 6, class: "agNodeCountBg"});
  const pillTx = agSvgEl("text", {x: nodeW - pillW / 2 - 8, y: 22.5, "text-anchor": "middle", class: "agNodeCountText"});
  pillTx.textContent = countStr;
  const tip = agSvgEl("title");
  tip.textContent = n.label + " (" + n.kind + ") · " + (n.sub_label || "");

  gEl.append(rect, strip, lbl, sub, pillBg, pillTx, tip);
  gEl.addEventListener("click", ev => {
   ev.stopPropagation();
   selectGraphNode(graphSelectedID === n.id ? "" : n.id);
  });
  gEl.addEventListener("keydown", ev => {
   if (ev.key === "Enter" || ev.key === " ") {
    ev.preventDefault();
    selectGraphNode(graphSelectedID === n.id ? "" : n.id);
   }
  });
  nodeFrag.append(gEl);
  agNodeEls.set(n.id, {node: n, el: gEl, sev});
 }
 nodesG.replaceChildren(nodeFrag);

 if (graphSelectedID && !agNodeEls.has(graphSelectedID)) graphSelectedID = "";
 applyGraphTransform();
 updateGraphHighlight();
 renderGraphDetailDrawer();
}

function renderGraphTab() {
 by("agRefresh").hidden = mode === "demo";
 if (mode === "demo") {
  setGraphStatus("");
  const projected = buildAttackGraphFromSnapshotJS(data, graphFilter);
  renderAttackGraph(projected);
  return;
 }
 if (graphLastChecked) by("foot").textContent = "拓扑核对于 " + graphLastChecked + " UTC";
 else if (graphData?.generated_at) by("foot").textContent = "拓扑更新于 " + stamp(graphData.generated_at) + " UTC";
 if (graphData) {
  renderAttackGraph(graphData);
 } else {
  renderAttackGraph({campaigns: [], nodes: [], edges: [], meta: {node_count: 0, edge_count: 0, cross_worker_edges: 0}});
  fetchAttackGraph(false);
 }
}

async function fetchAttackGraph(manual) {
 if (offline || mode !== "live" || !key || document.hidden) return false;
 if (graphCtrl && !manual) return false;
 if (graphCtrl) { graphCtrl.abort(); graphCtrl = null; }
 const ctrl = new AbortController();
 const timeout = setTimeout(() => ctrl.abort(), 6000);
 graphCtrl = ctrl;
 const isCurrent = () => graphCtrl === ctrl && mode === "live" && !!key;

 let url = "/control/attack-graph";
 if (graphFilter && AG_CAMPAIGN_RE.test(graphFilter)) {
  url += "?campaign=" + graphFilter;
 }
 const headers = {Authorization: "Bearer " + key};
 if (graphETag && graphETagURL === url) headers["If-None-Match"] = graphETag;

 try {
  const response = await fetch(url, {headers, cache: "no-store", credentials: "omit", redirect: "error", signal: ctrl.signal});
  if (!isCurrent()) return false;
  if (response.status === 401) { unauthorized(); return false; }
  if (response.status === 429) {
   setGraphStatus("攻击拓扑拉取触发限流 (429)，已保留上次图谱并稍后自动重试。");
   return false;
  }
  const checked = stamp(response.headers.get("Date") || new Date());
  const validator = response.headers.get("ETag") || "";
  if (response.status === 304 && graphETag && graphETagURL === url && validator === graphETag) {
   graphLastChecked = checked;
   connect("实时连接", "on");
   setGraphStatus("");
   if (tab === "graph") by("foot").textContent = "拓扑核对于 " + checked + " UTC";
   return true;
  }
  if (!response.ok) throw new Error("attack graph unavailable");
  const next = await response.json();
  if (!isCurrent()) return false;
  graphData = next;
  graphETag = validator;
  graphETagURL = url;
  graphLastChecked = checked;
  connect("实时连接", "on");
  setGraphStatus("");
  if (tab === "graph") {
   by("foot").textContent = "拓扑更新于 " + checked + " UTC";
   renderAttackGraph(graphData);
  }
  return true;
 } catch {
  if (isCurrent()) {
   connect("连接中断", "off");
   setGraphStatus("暂时无法拉取 /control/attack-graph，已保留上次拓扑视图。");
  }
  return false;
 } finally {
  clearTimeout(timeout);
  if (graphCtrl === ctrl) graphCtrl = null;
 }
}

function zoomAttackGraph(factor, anchorX, anchorY) {
 const nextScale = Math.max(0.45, Math.min(2.4, agTransform.scale * factor));
 if (anchorX !== undefined && anchorY !== undefined) {
  const ratio = nextScale / agTransform.scale;
  agTransform.tx = anchorX - (anchorX - agTransform.tx) * ratio;
  agTransform.ty = anchorY - (anchorY - agTransform.ty) * ratio;
 }
 agTransform.scale = nextScale;
 applyGraphTransform();
}

by("agCampaign").addEventListener("change", ev => {
 graphFilter = ev.target.value || "";
 graphSelectedID = "";
 graphETag = "";
 graphETagURL = "";
 if (mode === "demo") {
  renderGraphTab();
 } else {
  fetchAttackGraph(true);
 }
});
by("agZoomIn").addEventListener("click", () => zoomAttackGraph(1.2, 560, 270));
by("agZoomOut").addEventListener("click", () => zoomAttackGraph(1 / 1.2, 560, 270));
by("agZoomReset").addEventListener("click", () => {
 agTransform = {tx: 0, ty: 0, scale: 1};
 applyGraphTransform();
});
by("agRefresh").addEventListener("click", () => fetchAttackGraph(true));

const agSvgCanvas = by("attackGraphSvg");
agSvgCanvas.addEventListener("wheel", ev => {
 ev.preventDefault();
 const rect = agSvgCanvas.getBoundingClientRect();
 const vb = agSvgCanvas.viewBox.baseVal;
 const ax = vb.width ? ((ev.clientX - rect.left) / rect.width) * vb.width : 560;
 const ay = vb.height ? ((ev.clientY - rect.top) / rect.height) * vb.height : 270;
 zoomAttackGraph(ev.deltaY < 0 ? 1.12 : 1 / 1.12, ax, ay);
}, {passive: false});

agSvgCanvas.addEventListener("pointerdown", ev => {
 if (ev.button !== 0 || ev.target.closest(".agNode")) return;
 agDrag = {x: ev.clientX, y: ev.clientY, tx: agTransform.tx, ty: agTransform.ty, moved: false};
 agSvgCanvas.classList.add("agDragging");
 if (agSvgCanvas.setPointerCapture) agSvgCanvas.setPointerCapture(ev.pointerId);
});
agSvgCanvas.addEventListener("pointermove", ev => {
 if (!agDrag) return;
 const dx = ev.clientX - agDrag.x;
 const dy = ev.clientY - agDrag.y;
 if (Math.abs(dx) > 3 || Math.abs(dy) > 3) agDrag.moved = true;
 const rect = agSvgCanvas.getBoundingClientRect();
 const vb = agSvgCanvas.viewBox.baseVal;
 const sx = rect.width ? (vb.width / rect.width) : 1;
 const sy = rect.height ? (vb.height / rect.height) : 1;
 agTransform.tx = agDrag.tx + dx * sx;
 agTransform.ty = agDrag.ty + dy * sy;
 applyGraphTransform();
});
const endAgDrag = ev => {
 if (!agDrag) return;
 const wasMoved = agDrag.moved;
 agDrag = null;
 agSvgCanvas.classList.remove("agDragging");
 if (agSvgCanvas.releasePointerCapture && ev.pointerId !== undefined) {
  try { agSvgCanvas.releasePointerCapture(ev.pointerId); } catch {}
 }
 if (!wasMoved && !ev.target.closest(".agNode")) {
  selectGraphNode("");
 }
};
agSvgCanvas.addEventListener("pointerup", endAgDrag);
agSvgCanvas.addEventListener("pointercancel", endAgDrag);
document.addEventListener("keydown", ev => {
 if (ev.key === "Escape" && tab === "graph" && by("metricsDrawer").hidden && by("taxiiDrawer").hidden && by("mitigationDrawer").hidden && graphSelectedID) {
  selectGraphNode("");
 }
});
// === END ATTACK GRAPH MODULE ===

// === BEGIN CLUSTER PLANE MODULE ===
let clusterData = null;
let clusterETag = "";
let clusterCtrl = null;
let clusterLastChecked = "";

function clEl(tag, cls, text) {
 const el = document.createElement(tag);
 if (cls) el.className = cls;
 if (text !== undefined) el.textContent = String(text);
 return el;
}

function clFormatTime(iso) {
 if (!iso) return "—";
 const ts = Date.parse(iso);
 if (!Number.isFinite(ts)) return String(iso);
 return new Date(ts).toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

function setClusterStatus(msg) {
 const box = by("clusterStatus");
 if (!box) return;
 box.hidden = !msg;
 box.textContent = msg || "";
}

function resetClusterLive() {
 if (clusterCtrl) { clusterCtrl.abort(); clusterCtrl = null; }
 clusterData = null;
 clusterETag = "";
 clusterLastChecked = "";
}

function resetClusterView() {
 resetClusterLive();
 setClusterStatus("");
}

function buildOfflineClusterState() {
 return {
  schema_version: "ouroboros-cluster-v1",
  generated_at: data?.at || "",
  build: init.build || "",
  node_id: "offline-replay",
  federation: {
   enabled: false,
   node_id: "offline-replay",
   listen_addr: "",
   peers_configured: 0,
   peers_healthy: 0,
   active_verdicts: 0,
   envelopes_sent: 0,
   envelopes_recv: 0,
   verdicts_sent: 0,
   verdicts_ingested: 0,
   auth_failures: 0,
   replay_rejected: 0,
   loop_ignored: 0,
   push_errors: 0,
   dropped: 0,
   peers: []
  },
  bundle: {
   published: false
  },
  siem: {
   enabled: false,
   format: "",
   target_redacted: "",
   queue_depth: 0,
   queue_capacity: 0,
   delivered: 0,
   dropped: 0,
   errors: 0
  }
 };
}

function renderCluster(st) {
 const state = st || buildOfflineClusterState();
 const fed = state.federation || {};
 const bndl = state.bundle || {};
 const peers = Array.isArray(fed.peers) ? fed.peers : [];
 const nodeID = state.node_id || fed.node_id || "standalone";
 const buildVer = state.build || init.build || "—";

 const modeBadge = by("clusterModeBadge");
 if (modeBadge) {
  modeBadge.textContent = fed.enabled ? "联邦集群已启用" : "单机模式";
  modeBadge.className = "pill " + (fed.enabled ? "good" : "low");
 }

 const metaEl = by("clusterMeta");
 if (metaEl) {
  const srcLabel = mode === "demo" ? "离线回放默认单机视图" : "GET /control/cluster (ouroboros-cluster-v1)";
  const listenPart = fed.listen_addr ? (" · 监听 " + fed.listen_addr) : "";
  metaEl.textContent = srcLabel + " · 节点 " + nodeID + " · 版本 " + buildVer + listenPart;
 }

 const summaryGrid = by("clusterSummaryGrid");
 if (summaryGrid) {
  const cards = [
   [
    "本机节点与版本",
    nodeID,
    "构建版本 " + buildVer + (fed.listen_addr ? (" · " + fed.listen_addr) : " · 未开启联邦监听"),
    ""
   ],
   [
    "联邦启用状态",
    fed.enabled ? "已启用" : "未启用",
    "健康 Peers " + num(fed.peers_healthy || 0) + " / " + num(fed.peers_configured || peers.length),
    ""
   ],
   [
    "联邦裁决与同步",
    num(fed.active_verdicts || 0) + " 活跃",
    "发送 " + num(fed.verdicts_sent || 0) + " · 接收 " + num(fed.verdicts_ingested || 0) + " · 推送错误 " + num(fed.push_errors || 0),
    ""
   ],
   [
    "签名策略包",
    bndl.published ? ("Rev #" + num(bndl.revision || 0)) : "未发布",
    bndl.published ? (bndl.bundle_id || "已托管 /federation/bundle") : "未托管签名策略包 (/federation/bundle)",
    " clusterStatAccent"
   ]
  ];
  const frag = document.createDocumentFragment();
  for (const [label, val, hint, extraCls] of cards) {
   const card = clEl("section", "clusterStat" + extraCls);
   card.append(clEl("div", "row", label), clEl("strong", "", val), clEl("small", "", hint));
   frag.append(card);
  }
  summaryGrid.replaceChildren(frag);
 }

 const bundleBadge = by("clusterBundleBadge");
 if (bundleBadge) {
  bundleBadge.textContent = bndl.published ? ("已发布 · Rev #" + num(bndl.revision || 0)) : "未发布";
  bundleBadge.className = "pill " + (bndl.published ? "good" : "low");
 }

 const bundleGrid = by("clusterBundleGrid");
 if (bundleGrid) {
  const bItems = [
   ["发布状态", bndl.published ? "已发布 (Published)" : "未发布 (Unpublished)"],
   ["Revision", bndl.published && bndl.revision ? ("#" + num(bndl.revision)) : "—"],
   ["Bundle ID", bndl.bundle_id || "—"],
   ["Issuer", bndl.issuer || "—"],
   ["Key ID", bndl.key_id || "—"],
   ["Expires At", bndl.expires_at ? clFormatTime(bndl.expires_at) : (bndl.published ? "无过期限制" : "—")],
   ["Issued At", clFormatTime(bndl.issued_at)],
   ["ETag / 体积", bndl.etag ? (bndl.etag + (bndl.size_bytes ? (" · " + bytes(bndl.size_bytes)) : "")) : "—"],
   ["Policy SHA-256", bndl.policy_sha256 ? (bndl.policy_sha256.slice(0, 24) + (bndl.policy_sha256.length > 24 ? "…" : "")) : "—"],
   ["托管更新时间", clFormatTime(bndl.published_at)]
  ];
  const bFrag = document.createDocumentFragment();
  for (const [k, v] of bItems) {
   const item = clEl("div", "clusterKVItem");
   item.append(clEl("span", "clusterKVKey", k), clEl("span", "clusterKVVal", v));
   bFrag.append(item);
  }
  bundleGrid.replaceChildren(bFrag);
 }

 const syncBadge = by("clusterSyncBadge");
 if (syncBadge) {
  syncBadge.textContent = fed.enabled ? ("Peers " + num(fed.peers_healthy || 0) + "/" + num(fed.peers_configured || peers.length)) : "单机未启用";
  syncBadge.className = "pill " + (fed.enabled ? ((fed.push_errors || 0) > 0 ? "warn" : "good") : "low");
 }

 const counterGrid = by("clusterCounterGrid");
 if (counterGrid) {
  const cItems = [
   ["信封发送 / 接收", num(fed.envelopes_sent || 0) + " / " + num(fed.envelopes_recv || 0)],
   ["裁决发送 / 接收", num(fed.verdicts_sent || 0) + " / " + num(fed.verdicts_ingested || 0)],
   ["当前活跃联邦裁决", num(fed.active_verdicts || 0)],
   ["HMAC 鉴权失败", num(fed.auth_failures || 0)],
   ["重放与时钟偏移拒绝", num(fed.replay_rejected || 0)],
   ["自环 / 远端回路拦截", num(fed.loop_ignored || 0)],
   ["Peer 推送错误", num(fed.push_errors || 0)],
   ["Outbox 队列丢弃", num(fed.dropped || 0)]
  ];
  const cFrag = document.createDocumentFragment();
  for (const [k, v] of cItems) {
   const item = clEl("div", "clusterKVItem");
   item.append(clEl("span", "clusterKVKey", k), clEl("span", "clusterKVVal", v));
   cFrag.append(item);
  }
  counterGrid.replaceChildren(cFrag);
 }

 const peersCountEl = by("clusterPeersCount");
 if (peersCountEl) {
  peersCountEl.textContent = num(peers.length) + " 个已配置 Peer · " + num(fed.peers_healthy || 0) + " 个健康";
 }

 const rowsEl = by("clusterPeersRows");
 if (rowsEl) {
  const rFrag = document.createDocumentFragment();
  if (!peers.length) {
   const tr = clEl("tr");
   const td = clEl("td", "clusterEmptyCell", fed.enabled ? "当前节点以纯接收/托管模式运行，未配置出站联邦 Peer。" : "当前为单机模式，未配置联邦 Peer。可通过 -fed-listen / -fed-peers 启动多节点联邦。");
   td.colSpan = 6;
   tr.append(td);
   rFrag.append(tr);
  } else {
   for (const p of peers) {
    const tr = clEl("tr");
    const urlTd = clEl("td", "mono", p.url || "—");
    const healthTd = clEl("td");
    let healthLabel = "待探测";
    let healthCls = "pill low";
    if (p.healthy) {
     healthLabel = "健康";
     healthCls = "pill good";
    } else if ((p.consecutive_failures || 0) > 0 || (p.failure_total || 0) > 0) {
     healthLabel = "异常";
     healthCls = "pill critical";
    }
    healthTd.append(clEl("span", healthCls, healthLabel));
    const consTd = clEl("td", "mono", num(p.consecutive_failures || 0));
    const ratioTd = clEl("td", "mono", num(p.success_total || 0) + " / " + num(p.failure_total || 0));
    const lastSuccTd = clEl("td", "mono", clFormatTime(p.last_success));
    const lastFailTd = clEl("td", "mono", clFormatTime(p.last_failure));
    tr.append(urlTd, healthTd, consTd, ratioTd, lastSuccTd, lastFailTd);
    rFrag.append(tr);
   }
  }
  rowsEl.replaceChildren(rFrag);
 }
}

function renderClusterTab() {
 const refreshBtn = by("clusterRefresh");
 if (refreshBtn) refreshBtn.hidden = mode === "demo";
 if (mode === "demo") {
  setClusterStatus("");
  renderCluster(buildOfflineClusterState());
  return;
 }
 if (clusterLastChecked) by("foot").textContent = "集群核对于 " + clusterLastChecked + " UTC";
 else if (clusterData?.generated_at) by("foot").textContent = "集群更新于 " + stamp(clusterData.generated_at) + " UTC";
 if (clusterData) {
  renderCluster(clusterData);
 } else {
  renderCluster(buildOfflineClusterState());
  fetchClusterState(false);
 }
}

async function fetchClusterState(manual) {
 if (offline || mode !== "live" || !key || document.hidden) return false;
 if (clusterCtrl && !manual) return false;
 if (clusterCtrl) { clusterCtrl.abort(); clusterCtrl = null; }
 const ctrl = new AbortController();
 const timeout = setTimeout(() => ctrl.abort(), 6000);
 clusterCtrl = ctrl;
 const isCurrent = () => clusterCtrl === ctrl && mode === "live" && !!key;

 const headers = {Authorization: "Bearer " + key};
 if (clusterETag) headers["If-None-Match"] = clusterETag;

 try {
  const response = await fetch("/control/cluster", {
   headers,
   cache: "no-store",
   credentials: "omit",
   redirect: "error",
   signal: ctrl.signal
  });
  if (!isCurrent()) return false;
  if (response.status === 401) { unauthorized(); return false; }
  const checked = stamp(response.headers.get("Date") || new Date());
  const validator = response.headers.get("ETag") || "";
  if (response.status === 304 && clusterETag && validator === clusterETag) {
   clusterLastChecked = checked;
   connect("实时连接", "on");
   setClusterStatus("");
   if (tab === "cluster") by("foot").textContent = "集群核对于 " + checked + " UTC";
   renderSIEMPanel(clusterData?.siem || null);
   return true;
  }
  if (!response.ok) throw new Error("cluster state unavailable");
  const next = await response.json();
  if (!isCurrent()) return false;
  clusterData = next;
  clusterETag = validator;
  clusterLastChecked = checked;
  connect("实时连接", "on");
  setClusterStatus("");
  renderSIEMPanel(clusterData?.siem || null);
  if (tab === "cluster") {
   by("foot").textContent = "集群更新于 " + checked + " UTC";
   renderCluster(clusterData);
  } else if (tab === "rules" && data) {
   rules();
  }
  return true;
 } catch {
  if (isCurrent()) {
   connect("连接中断", "off");
   setClusterStatus("暂时无法拉取 /control/cluster，已保留上次集群视图并自动重试。");
  }
  return false;
 } finally {
  clearTimeout(timeout);
  if (clusterCtrl === ctrl) clusterCtrl = null;
 }
}

by("clusterRefresh").addEventListener("click", () => fetchClusterState(true));
// === END CLUSTER PLANE MODULE ===

// === BEGIN TAXII 2.1 MODULE ===
const TAXII_ACCEPT = "application/taxii+json;version=2.1";
const TAXII_DISCOVERY_URL = "/control/taxii2/";
const TAXII_API_ROOT_URL = "/control/taxii2/api/";
const TAXII_COLLECTIONS_URL = "/control/taxii2/api/collections/";

let taxiiCtrl = null;
let taxiiDiscovery = null;
let taxiiRoot = null;
let taxiiCollection = null;
let taxiiObjectsETag = "";
let taxiiLastQueryKey = "";
let taxiiNextCursor = "";
let taxiiRawJSON = "";

function txEl(tag, cls, text) {
 const el = document.createElement(tag);
 if (cls) el.className = cls;
 if (text !== undefined) el.textContent = String(text);
 return el;
}

function setTaxiiStatus(msg) {
 const box = by("taxiiStatus");
 if (!box) return;
 box.hidden = !msg;
 box.textContent = msg || "";
}

function resetTaxiiState() {
 if (taxiiCtrl) { taxiiCtrl.abort(); taxiiCtrl = null; }
 taxiiDiscovery = null;
 taxiiRoot = null;
 taxiiCollection = null;
 taxiiObjectsETag = "";
 taxiiLastQueryKey = "";
 taxiiNextCursor = "";
 taxiiRawJSON = "";
 const nextBtn = by("taxiiNext");
 if (nextBtn) nextBtn.hidden = true;
 const summaryEl = by("taxiiSummary");
 if (summaryEl) summaryEl.replaceChildren();
 const preEl = by("taxiiPre");
 if (preEl) preEl.textContent = "";
}

function closeTaxiiDrawer() {
 if (taxiiCtrl) { taxiiCtrl.abort(); taxiiCtrl = null; }
 const drawer = by("taxiiDrawer");
 if (drawer) drawer.hidden = true;
 setTaxiiStatus("");
}

function isSafeTaxiiID(id) {
 if (typeof id !== "string" || id.length < 2 || id.length > 64) return false;
 for (let i = 0; i < id.length; i++) {
  const ch = id.charCodeAt(i);
  const ok = (ch >= 48 && ch <= 57) || (ch >= 97 && ch <= 122) || (ch >= 65 && ch <= 90) || ch === 45;
  if (!ok) return false;
 }
 return true;
}

function renderTaxiiSummary(info) {
 const grid = by("taxiiSummary");
 if (!grid) return;
 const col = info.collection || {};
 const env = info.envelope || {};
 const objs = Array.isArray(env.objects) ? env.objects : [];
 const items = [
  ["API Root", info.apiRoot || TAXII_API_ROOT_URL],
  ["只读集合", (col.title || "ouroboros-verdicts") + (col.id ? (" · " + col.id) : "")],
  ["权限与媒体类型", "can_read=" + String(Boolean(col.can_read)) + " · can_write=" + String(Boolean(col.can_write)) + " · STIX 2.1"],
  ["当前页对象 / 分页", num(objs.length) + " 个对象" + (env.more && env.next ? (" · more=true (next=" + env.next + ")") : " · more=false")],
  ["X-TAXII-Date-Added-First", info.dateFirst || "—"],
  ["X-TAXII-Date-Added-Last", info.dateLast || "—"]
 ];
 const frag = document.createDocumentFragment();
 for (const [k, v] of items) {
  const card = txEl("div", "clusterKVItem");
  card.append(txEl("span", "clusterKVKey", k), txEl("span", "clusterKVVal", v));
  frag.append(card);
 }
 grid.replaceChildren(frag);
}

async function taxiiFetch(path, extraHeaders, signal) {
 const headers = Object.assign({
  Authorization: "Bearer " + key,
  Accept: TAXII_ACCEPT
 }, extraHeaders || {});
 return fetch(path, {
  headers,
  cache: "no-store",
  credentials: "omit",
  redirect: "error",
  signal
 });
}

async function loadTaxii(useNextCursor) {
 if (offline || mode !== "live" || !key) return;
 if (taxiiCtrl) { taxiiCtrl.abort(); taxiiCtrl = null; }
 const ctrl = new AbortController();
 const timeout = setTimeout(() => ctrl.abort(), 6000);
 taxiiCtrl = ctrl;
 const isCurrent = () => taxiiCtrl === ctrl && mode === "live" && !!key;

 setTaxiiStatus("");
 const metaEl = by("taxiiMeta");
 if (metaEl) metaEl.textContent = "加载 /control/taxii2/ 中…";

 try {
  if (!taxiiDiscovery || !taxiiRoot || !taxiiCollection) {
   const dRes = await taxiiFetch(TAXII_DISCOVERY_URL, null, ctrl.signal);
   if (!isCurrent()) return;
   if (dRes.status === 401) { unauthorized(); return; }
   if (dRes.status === 429) { setTaxiiStatus("TAXII 2.1 请求达到限流阈值 (429)，请稍后重试。"); return; }
   if (!dRes.ok) throw new Error("discovery failed");
   taxiiDiscovery = await dRes.json();
   if (!isCurrent()) return;

   const rootPath = taxiiDiscovery && taxiiDiscovery.default === TAXII_API_ROOT_URL ? TAXII_API_ROOT_URL : TAXII_API_ROOT_URL;
   const rRes = await taxiiFetch(rootPath, null, ctrl.signal);
   if (!isCurrent()) return;
   if (rRes.status === 401) { unauthorized(); return; }
   if (rRes.status === 429) { setTaxiiStatus("TAXII 2.1 请求达到限流阈值 (429)，请稍后重试。"); return; }
   if (!rRes.ok) throw new Error("api root failed");
   taxiiRoot = await rRes.json();
   if (!isCurrent()) return;

   const cRes = await taxiiFetch(TAXII_COLLECTIONS_URL, null, ctrl.signal);
   if (!isCurrent()) return;
   if (cRes.status === 401) { unauthorized(); return; }
   if (cRes.status === 429) { setTaxiiStatus("TAXII 2.1 请求达到限流阈值 (429)，请稍后重试。"); return; }
   if (!cRes.ok) throw new Error("collections failed");
   const colsDoc = await cRes.json();
   if (!isCurrent()) return;
   const cols = Array.isArray(colsDoc?.collections) ? colsDoc.collections : [];
   const picked = cols.find(c => c && c.can_read && isSafeTaxiiID(c.id));
   if (!picked) throw new Error("no readable taxii collection");
   taxiiCollection = picked;
  }

  const params = new URLSearchParams();
  const limitVal = by("taxiiLimit") ? by("taxiiLimit").value : "100";
  if (limitVal) params.set("limit", limitVal);
  const typeVal = by("taxiiType") ? by("taxiiType").value : "";
  if (typeVal) params.set("type", typeVal);
  if (useNextCursor && taxiiNextCursor) params.set("next", taxiiNextCursor);
  const queryKey = params.toString();
  const objURL = TAXII_COLLECTIONS_URL + taxiiCollection.id + "/objects/" + (queryKey ? ("?" + queryKey) : "");

  const extra = {};
  if (queryKey === taxiiLastQueryKey && taxiiObjectsETag) {
   extra["If-None-Match"] = taxiiObjectsETag;
  }
  const oRes = await taxiiFetch(objURL, extra, ctrl.signal);
  if (!isCurrent()) return;
  if (oRes.status === 401) { unauthorized(); return; }
  if (oRes.status === 429) {
   setTaxiiStatus("TAXII 2.1 请求达到限流阈值 (429)，请 1 秒后重试。");
   return;
  }
  const etagVal = oRes.headers.get("ETag") || "";
  if (oRes.status === 304 && taxiiObjectsETag && etagVal === taxiiObjectsETag) {
   if (metaEl) metaEl.textContent = "/control/taxii2/ · 304 Not Modified · 核对于 " + stamp(new Date()) + " UTC";
   return;
  }
  if (!oRes.ok) throw new Error("objects fetch failed");

  const env = await oRes.json();
  if (!isCurrent()) return;
  taxiiObjectsETag = etagVal;
  taxiiLastQueryKey = queryKey;
  taxiiNextCursor = env && env.more && env.next ? String(env.next) : "";
  const nextBtn = by("taxiiNext");
  if (nextBtn) nextBtn.hidden = !taxiiNextCursor;

  const dateFirst = oRes.headers.get("X-TAXII-Date-Added-First") || "";
  const dateLast = oRes.headers.get("X-TAXII-Date-Added-Last") || "";
  taxiiRawJSON = JSON.stringify(env, null, 2);
  const preEl = by("taxiiPre");
  if (preEl) preEl.textContent = taxiiRawJSON;

  renderTaxiiSummary({
   apiRoot: taxiiDiscovery?.default || TAXII_API_ROOT_URL,
   collection: taxiiCollection,
   envelope: env,
   dateFirst,
   dateLast
  });
  const count = Array.isArray(env?.objects) ? env.objects.length : 0;
  if (metaEl) {
   metaEl.textContent = "/control/taxii2/ · " + (taxiiCollection.title || "ouroboros-verdicts") + " · " + num(count) + " 个 STIX 2.1 对象 · " + stamp(new Date()) + " UTC";
  }
 } catch {
  if (isCurrent()) {
   setTaxiiStatus("无法拉取 TAXII 2.1 威胁情报集合，请检查本地观测台连接与 Bearer 密钥。");
  }
 } finally {
  clearTimeout(timeout);
  if (taxiiCtrl === ctrl) taxiiCtrl = null;
 }
}

by("openTaxii").addEventListener("click", () => {
 if (offline || mode !== "live" || !key) return;
 by("taxiiDrawer").hidden = false;
 taxiiNextCursor = "";
 loadTaxii(false);
});
by("taxiiRefresh").addEventListener("click", () => {
 taxiiNextCursor = "";
 loadTaxii(false);
});
by("taxiiNext").addEventListener("click", () => loadTaxii(true));
by("taxiiType").addEventListener("change", () => {
 taxiiNextCursor = "";
 loadTaxii(false);
});
by("taxiiLimit").addEventListener("change", () => {
 taxiiNextCursor = "";
 loadTaxii(false);
});
by("taxiiClose").addEventListener("click", closeTaxiiDrawer);
by("taxiiCopy").addEventListener("click", async () => {
 if (!taxiiRawJSON) return;
 try {
  await navigator.clipboard.writeText(taxiiRawJSON);
  setTaxiiStatus("已复制 TAXII 2.1 Envelope JSON 到剪贴板。");
 } catch {
  setTaxiiStatus("当前浏览器上下文不支持自动复制，请直接选中文本框内容复制。");
 }
});
by("taxiiDrawer").addEventListener("click", e => {
 if (e.target === by("taxiiDrawer")) closeTaxiiDrawer();
});
document.addEventListener("keydown", e => {
 if (e.key === "Escape" && !by("taxiiDrawer").hidden) closeTaxiiDrawer();
});
// === END TAXII 2.1 MODULE ===

// === BEGIN TIMELINE MODULE ===
const TL_SCHEMA_VERSION = "ouroboros-timeline-v1";
const TL_CAMPAIGN_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const TL_PHASES = [
 {phase: "reconnaissance", tactic: "Reconnaissance", label: "侦察探测"},
 {phase: "credential_access", tactic: "Credential Access", label: "凭据获取"},
 {phase: "initial_access", tactic: "Initial Access", label: "初始访问"},
 {phase: "discovery", tactic: "Discovery", label: "资产发现"},
 {phase: "execution", tactic: "Execution", label: "容器与执行"},
 {phase: "lateral_movement", tactic: "Lateral Movement", label: "横向移动"},
 {phase: "collection", tactic: "Collection", label: "数据采集"},
 {phase: "command_and_control", tactic: "Command and Control", label: "命令控制"},
 {phase: "exfiltration", tactic: "Exfiltration", label: "外带渗出"}
];
const TL_PHASE_BY_ID = Object.fromEntries(TL_PHASES.map((p, idx) => [p.phase, {...p, idx}]));
const TL_TACTIC_TO_PHASE = Object.fromEntries(TL_PHASES.map(p => [p.tactic, p.phase]));
const TL_SEV_LABELS = {info: "信息", low: "低", medium: "中", high: "高", critical: "严重"};
const TL_ACTION_LABELS = {
 mint: "签发 (mint)",
 relay: "中继 (relay)",
 redeem: "兑现 (redeem)",
 invalid: "伪造 (invalid)",
 probe: "探测 (probe)",
 recon: "侦察 (recon)",
 access: "访问 (access)",
 observed: "观测 (observed)"
};

let tlData = null;
let tlETag = "";
let tlETagURL = "";
let tlCtrl = null;
let tlFilter = "";
let tlLimit = 200;
let tlLastChecked = "";

function tlEl(tag, cls, text) {
 const el = document.createElement(tag);
 if (cls) el.className = cls;
 if (text !== undefined) el.textContent = String(text);
 return el;
}

function tlFormatDuration(ms) {
 const n = Number(ms || 0);
 if (!Number.isFinite(n) || n <= 0) return "0 ms";
 if (n < 1000) return num(Math.round(n)) + " ms";
 if (n < 60000) return (n / 1000).toFixed(2) + " s";
 const m = Math.floor(n / 60000);
 const s = ((n % 60000) / 1000).toFixed(1);
 return m + "m " + s + "s";
}

function tlFormatStamp(iso) {
 if (!iso) return "—";
 const ts = Date.parse(iso);
 if (!Number.isFinite(ts)) return String(iso);
 return new Date(ts).toISOString().slice(11, 19);
}

function setTimelineStatus(msg) {
 const box = by("tlStatus");
 if (!box) return;
 box.hidden = !msg;
 box.textContent = msg || "";
}

function resetTimelineLive() {
 if (tlCtrl) { tlCtrl.abort(); tlCtrl = null; }
 tlData = null;
 tlETag = "";
 tlETagURL = "";
 tlLastChecked = "";
}

function resetTimelineView() {
 resetTimelineLive();
 tlFilter = "";
 tlLimit = 200;
 if (by("tlCampaign")) by("tlCampaign").value = "";
 if (by("tlLimit")) by("tlLimit").value = "200";
 setTimelineStatus("");
}

function tlSevRank(sev) {
 const s = String(sev || "").toLowerCase();
 return s === "critical" ? 5 : s === "high" ? 4 : s === "medium" ? 3 : s === "low" ? 2 : s === "info" ? 1 : 0;
}

function tlMaxSev(a, b) {
 return tlSevRank(b) > tlSevRank(a) ? b : (a || "info");
}

function tlResolvePhase(mitreIDs, proto, rkRaw, tokAction) {
 let bestIdx = -1;
 for (const id of (mitreIDs || [])) {
  const spec = AG_MITRE_CATALOG[id];
  if (!spec) continue;
  const p = TL_TACTIC_TO_PHASE[spec.tactic];
  const info = p ? TL_PHASE_BY_ID[p] : null;
  if (info && info.idx > bestIdx) bestIdx = info.idx;
 }
 const rk = String(rkRaw || "").toLowerCase();
 if (bestIdx >= 0) {
  if (proto === "socks5" || rk === "socks_decoy") {
   const lateral = TL_PHASE_BY_ID["lateral_movement"];
   if (lateral && bestIdx < lateral.idx) bestIdx = lateral.idx;
  }
  const spec = TL_PHASES[bestIdx];
  return {phase: spec.phase, tactic: spec.tactic};
 }
 if (proto === "dns" || rk === "dns_decoy") return {phase: "exfiltration", tactic: "Exfiltration"};
 if (proto === "smtp" || rk === "smtp_decoy") return {phase: "command_and_control", tactic: "Command and Control"};
 if (["grpc", "amqp", "mqtt", "mongodb", "kafka", "nats", "modbus", "registry", "redis", "postgres", "mysql", "memcached", "ai_gateway", "search", "s3", "git"].includes(proto) || rk === "grpc_decoy" || rk === "mqtt_decoy" || rk === "mongo_decoy" || rk === "kafka_decoy" || rk === "nats_decoy" || rk === "modbus_decoy" || rk.startsWith("registry_")) {
  return {phase: "collection", tactic: "Collection"};
 }
 if (proto === "ssh" || proto === "websocket" || proto === "socks5" || rk === "ssh_decoy" || rk === "ws_decoy" || rk === "socks_decoy") {
  return {phase: "lateral_movement", tactic: "Lateral Movement"};
 }
 if (proto === "container_api" || rk.startsWith("container_api_")) return {phase: "execution", tactic: "Execution"};
 if (proto === "ldap" || rk === "ldap_decoy") return {phase: "discovery", tactic: "Discovery"};
 if (tokAction === "redeemed" || tokAction === "invalid") return {phase: "initial_access", tactic: "Initial Access"};
 if (proto === "agent_trap" || rk.startsWith("agent_trap_")) return {phase: "reconnaissance", tactic: "Reconnaissance"};
 if (tokAction === "issued" || ["vault", "consul", "etcd", "canary"].includes(proto)) {
  return {phase: "credential_access", tactic: "Credential Access"};
 }
 return {phase: "reconnaissance", tactic: "Reconnaissance"};
}

function tlInferChannel(rkRaw, pathRaw, proto) {
 const rk = String(rkRaw || "").toLowerCase();
 const lp = agStripQueryLower(pathRaw);
 if (rk === "recon_env" || lp === "/.env") return "env";
 if (rk === "recon_git") return "git";
 if (rk === "labyrinth_git") return "git_commit";
 if (rk === "recon_openapi" || lp === "/openapi.json" || lp === "/swagger.json") return "openapi";
 if (rk === "auth_login") return "login";
 if (rk === "auth_exchange") return "exchange";
 if (rk.startsWith("secret_")) return "secret";
 if (rk.startsWith("rotate_")) return "rotate";
 if (rk.startsWith("verify_")) return "verify";
 if (rk === "decoy_actuator" || lp === "/actuator" || lp.startsWith("/actuator/")) return "actuator";
 if (rk.startsWith("mcp_") || proto === "mcp") return "mcp_jsonrpc";
 if (rk.startsWith("cloud_meta_") || lp.startsWith("/latest/meta-data")) return "cloud_meta";
 if (rk.startsWith("k8s_")) return "k8s_api";
 if (rk.startsWith("labyrinth_s3_") || proto === "s3") return "object_store";
 if (rk.startsWith("ai_gateway") || proto === "ai_gateway") return "ai_gateway";
 if (rk.startsWith("registry_")) return "registry";
 if (rk.startsWith("container_api_") || proto === "container_api") return "container_api";
 if (rk === "grpc_decoy" || proto === "grpc") return "grpc";
 if (rk === "mqtt_decoy" || proto === "mqtt") return "mqtt";
 if (rk === "socks_decoy" || lp === "/socks5" || lp.startsWith("/socks5/") || proto === "socks5") return "socks5";
 if (rk === "mongo_decoy" || lp === "/mongo" || lp.startsWith("/mongo/") || lp === "/mongodb" || lp.startsWith("/mongodb/") || proto === "mongodb") return "mongodb";
 if (rk === "kafka_decoy" || lp === "/kafka" || lp.startsWith("/kafka/") || proto === "kafka") return "kafka";
 if (rk === "nats_decoy" || lp === "/nats" || lp.startsWith("/nats/") || proto === "nats") return "nats";
 if (rk === "modbus_decoy" || lp === "/modbus" || lp.startsWith("/modbus/") || proto === "modbus") return "modbus";
 if (agIsRegistryPath(lp) || proto === "registry") return "registry";
 if (rk.startsWith("agent_trap_") || agIsAgentTrapPath(lp) || proto === "agent_trap") return "agent_trap";
 if (proto && proto !== "http") return proto;
 return "";
}

function tlIsProbeRoute(rkRaw) {
 const rk = String(rkRaw || "").toLowerCase();
 return ["mcp_probe", "graphql_probe", "ssh_decoy", "redis_decoy", "pg_decoy", "mysql_decoy",
  "ldap_decoy", "memcached_decoy", "amqp_decoy", "grpc_decoy", "mqtt_decoy", "socks_decoy", "mongo_decoy", "kafka_decoy", "nats_decoy", "modbus_decoy", "dns_decoy", "smtp_decoy",
  "ws_decoy", "ws_upgrade_required"].includes(rk) ||
  rk.startsWith("catch_all") || rk.startsWith("decoy_") || rk.startsWith("registry_") || rk.startsWith("container_api_") ||
  rk.startsWith("vault_") || rk.startsWith("consul_") || rk.startsWith("etcd_") || rk.startsWith("search_") ||
  rk.startsWith("agent_trap_");
}

// Offline client-side kill-chain and HoneyToken lineage projection for ARTEX 16-step replay frames.
function buildTimelineFromSnapshotJS(snap, campaignFilter, limitVal) {
 const limit = Math.max(1, Math.min(500, Number(limitVal || 200) || 200));
 const campMap = new Map();
 for (const c of (snap?.recent || [])) { if (c.id) campMap.set(c.id, c); }
 for (const c of (snap?.active || [])) { if (c.id) campMap.set(c.id, c); }
 for (const ev of (snap?.events || [])) {
  if (ev.campaign_id && !campMap.has(ev.campaign_id)) campMap.set(ev.campaign_id, {id: ev.campaign_id, state: "observed", workers: [], tokens: []});
 }
 for (const sig of (snap?.signals?.items || [])) {
  if (sig.campaign_id && !campMap.has(sig.campaign_id)) campMap.set(sig.campaign_id, {id: sig.campaign_id, state: "observed", workers: [], tokens: []});
 }
 const allCampaigns = [...campMap.keys()].sort();
 const selectedCIDs = allCampaigns.filter(cid => !campaignFilter || cid === campaignFilter);
 const selectedSet = new Set(selectedCIDs);
 if (!selectedCIDs.length) {
  return {
   schema_version: TL_SCHEMA_VERSION,
   generated_at: snap?.at || "",
   meta: {
    event_count: 0, total_matched_events: 0, limit, truncated: false,
    campaign_count: 0, lineage_count: 0, cross_worker_hops: 0, cross_protocol_hops: 0,
    total_duration_ms: 0, campaign_filter: campaignFilter || "", revision: "offline-replay"
   },
   campaigns: allCampaigns,
   events: [],
   lineages: [],
   phase_summary: []
  };
 }

 const tokenOrigins = new Map();
 const summaryTokenOrder = [];
 for (const cid of selectedCIDs) {
  const camp = campMap.get(cid);
  for (const tok of (camp?.tokens || [])) {
   if (!tok.token_id) continue;
   const tkey = cid + "\0" + tok.token_id;
   const ch = String(tok.channel || "").trim();
   if (!tokenOrigins.has(tkey)) summaryTokenOrder.push(tkey);
   tokenOrigins.set(tkey, {
    campaign_id: cid,
    token_id: tok.token_id,
    channel: ch,
    worker: tok.origin_worker_id || "",
    protocol: ch ? agChannelToProtocol(ch) : "",
    issued_at: tok.issued_at || "",
    redeemed: tok.redeemed_count || 0,
    last_redeemer: tok.last_redeemer || ""
   });
  }
 }

 const sigByEvent = new Map();
 for (const sig of (snap?.signals?.items || [])) {
  if (!selectedSet.has(sig.campaign_id)) continue;
  const sigSev = sig.severity || ruleDefs[sig.rule]?.sev || "low";
  let originW = "";
  for (const ep of (sig.evidence || [])) {
   if (ep.action === "honeytoken_issued" && ep.worker_id && !originW) originW = ep.worker_id;
  }
  if (sig.honeytoken_id) {
   const tkey = sig.campaign_id + "\0" + sig.honeytoken_id;
   let orig = tokenOrigins.get(tkey);
   if (!orig) {
    orig = {campaign_id: sig.campaign_id, token_id: sig.honeytoken_id, channel: "", worker: "", protocol: "", issued_at: "", redeemed: 0, last_redeemer: ""};
    tokenOrigins.set(tkey, orig);
   }
   if (!orig.worker && originW) orig.worker = originW;
  }
  if (!sig.event_seq) continue;
  const ekey = sig.campaign_id + "\0" + String(sig.event_seq);
  let meta = sigByEvent.get(ekey);
  if (!meta) {
   meta = {rules: [], maxSev: "info", summary: "", summaryRank: 0, extraPaths: []};
   sigByEvent.set(ekey, meta);
  }
  if (sig.rule) meta.rules.push(sig.rule);
  meta.maxSev = tlMaxSev(meta.maxSev, sigSev);
  const sr = tlSevRank(sigSev);
  if (sig.summary && (!meta.summary || sig.rule === "multi_worker_correlation" || sr > meta.summaryRank)) {
   meta.summary = sig.summary;
   meta.summaryRank = sr;
  }
  for (const ep of (sig.evidence || [])) {
   if (ep.object && meta.extraPaths.length < 8) meta.extraPaths.push(ep.object);
  }
 }

 const matchedAll = (snap?.events || [])
  .filter(ev => selectedSet.has(ev.campaign_id))
  .slice()
  .sort((a, b) => {
   const ta = Date.parse(a.at || "") || 0;
   const tb = Date.parse(b.at || "") || 0;
   if (ta !== tb) return ta - tb;
   return (Number(a.seq || 0) - Number(b.seq || 0)) || String(a.campaign_id || "").localeCompare(String(b.campaign_id || ""));
  });

 for (const ev of matchedAll) {
  if (!ev.honeytoken_id) continue;
  const proto = agNormalizeProtocol(ev);
  const tkey = ev.campaign_id + "\0" + ev.honeytoken_id;
  let orig = tokenOrigins.get(tkey);
  if (!orig) {
   orig = {campaign_id: ev.campaign_id, token_id: ev.honeytoken_id, channel: "", worker: "", protocol: "", issued_at: "", redeemed: 0, last_redeemer: ""};
   tokenOrigins.set(tkey, orig);
  }
  if (ev.token_action === "issued") {
   if (!orig.worker && ev.worker_id) orig.worker = ev.worker_id;
   if (proto) orig.protocol = proto;
   if (!orig.issued_at && ev.at) orig.issued_at = ev.at;
   if (!orig.channel) orig.channel = tlInferChannel(ev.route_kind, ev.path, proto);
  } else if (!orig.channel) {
   orig.channel = tlInferChannel(ev.route_kind, ev.path, proto);
   if (!orig.protocol && orig.channel) orig.protocol = agChannelToProtocol(orig.channel);
  }
 }

 const totalMatched = matchedAll.length;
 const truncated = totalMatched > limit;
 const matched = truncated ? matchedAll.slice(0, limit) : matchedAll;
 let baseMS = 0;
 for (const ev of matched) {
  const ts = Date.parse(ev.at || "");
  if (Number.isFinite(ts) && ts > 0) { baseMS = ts; break; }
 }

 const events = [];
 const prevWorker = new Map();
 const prevProto = new Map();
 const hopsByToken = new Map();
 const tokenOrder = [];
 const seenTokenKey = new Set();

 for (let i = 0; i < matched.length; i++) {
  const ev = matched[i];
  const step = i + 1;
  const evMS = Date.parse(ev.at || "");
  const deltaMS = (baseMS > 0 && Number.isFinite(evMS) && evMS > baseMS) ? (evMS - baseMS) : 0;
  const proto = agNormalizeProtocol(ev);
  const sigMeta = sigByEvent.get(ev.campaign_id + "\0" + String(ev.seq || 0)) || null;
  const allRules = [...(ev.signals || []), ...(sigMeta ? sigMeta.rules : [])];
  const mitreSet = new Set(agMatchMITRE(ev.route_kind, ev.method, ev.path, ev.user_agent, ev.token_action, "", allRules, sigMeta ? sigMeta.extraPaths : null, sigMeta ? sigMeta.summary : ""));
  const mitreIDs = [...mitreSet].sort();
  const {phase, tactic} = tlResolvePhase(mitreIDs, proto, ev.route_kind, ev.token_action);

  const tkey = ev.honeytoken_id ? (ev.campaign_id + "\0" + ev.honeytoken_id) : "";
  const orig = tkey ? tokenOrigins.get(tkey) : null;
  const tokChan = tkey ? (orig?.channel || tlInferChannel(ev.route_kind, ev.path, proto)) : "";

  let action = "access";
  if (ev.token_action === "issued") action = "mint";
  else if (ev.token_action === "redeemed") action = "redeem";
  else if (ev.token_action === "invalid") action = "invalid";
  else if (allRules.includes("exploit_probe_captured") || tlIsProbeRoute(ev.route_kind)) action = "probe";
  else if (phase === "reconnaissance") action = "recon";

  let crossWorker = allRules.includes("multi_worker_correlation");
  if (prevWorker.get(ev.campaign_id) && ev.worker_id && prevWorker.get(ev.campaign_id) !== ev.worker_id) crossWorker = true;
  if (action === "redeem" && orig?.worker && ev.worker_id && orig.worker !== ev.worker_id) crossWorker = true;

  let crossProtocol = false;
  if (prevProto.get(ev.campaign_id) && proto && prevProto.get(ev.campaign_id) !== proto) crossProtocol = true;
  if (action === "redeem" && orig?.protocol && proto && orig.protocol !== proto) crossProtocol = true;

  if (ev.worker_id) prevWorker.set(ev.campaign_id, ev.worker_id);
  if (proto) prevProto.set(ev.campaign_id, proto);

  let sev = sigMeta ? sigMeta.maxSev : "info";
  for (const r of allRules) sev = tlMaxSev(sev, ruleDefs[r]?.sev || "low");
  if (action === "redeem") sev = tlMaxSev(sev, crossWorker ? "critical" : "medium");
  else if (action === "invalid") sev = tlMaxSev(sev, "medium");
  else if (action === "mint") sev = tlMaxSev(sev, "low");

  const summary = sigMeta?.summary || [
   (ev.method && ev.path) ? (ev.method + " " + ev.path) : (ev.path || ev.method || proto),
   ev.route_kind ? ("(" + ev.route_kind + ")") : "",
   ev.honeytoken_id ? ("[" + action + " " + ev.honeytoken_id + "]") : ""
  ].filter(Boolean).join(" ");

  events.push({
   step, timestamp: ev.at || "", delta_ms: deltaMS, campaign_id: ev.campaign_id || "",
   worker_id: ev.worker_id || "", ip: ev.ip || "", protocol: proto, phase, tactic,
   route_kind: ev.route_kind || "", action, severity: sev, depth: ev.depth || 0,
   mitre_ids: mitreIDs, token_id: ev.honeytoken_id || "", token_channel: tokChan,
   cross_worker: crossWorker, cross_protocol: crossProtocol, summary
  });

  if (tkey) {
   if (!seenTokenKey.has(tkey)) { seenTokenKey.add(tkey); tokenOrder.push(tkey); }
   if (!hopsByToken.has(tkey)) hopsByToken.set(tkey, []);
   const hopAct = ev.token_action === "issued" ? "mint" : ev.token_action === "redeemed" ? "redeem" : ev.token_action === "invalid" ? "invalid" : "observed";
   hopsByToken.get(tkey).push({
    eventIdx: i, step, at: ev.at || "", ms: Number.isFinite(evMS) ? evMS : 0,
    campaign_id: ev.campaign_id || "", token_id: ev.honeytoken_id, worker_id: ev.worker_id || "",
    protocol: proto, route_kind: ev.route_kind || "", baseAction: hopAct
   });
  }
 }

 for (const tkey of summaryTokenOrder) {
  if (!seenTokenKey.has(tkey)) { seenTokenKey.add(tkey); tokenOrder.push(tkey); }
 }

 const lineages = [];
 let summaryCrossWorkers = 0;
 for (const tkey of tokenOrder) {
  const refs = hopsByToken.get(tkey) || [];
  const orig = tokenOrigins.get(tkey);
  if (!refs.length) {
   if (!orig) continue;
   const cw = !!(orig.worker && orig.last_redeemer && orig.worker !== orig.last_redeemer);
   if (cw) summaryCrossWorkers++;
   const hops = [];
   if (orig.worker || orig.issued_at) {
    hops.push({step: 0, timestamp: orig.issued_at || "", worker_id: orig.worker, protocol: orig.protocol, action: "mint", route_kind: "", delta_ms: 0, cross_worker: false, cross_protocol: false});
   }
   if (orig.redeemed > 0 || orig.last_redeemer) {
    hops.push({step: 0, timestamp: "", worker_id: orig.last_redeemer, protocol: "", action: "redeem", route_kind: "", delta_ms: 0, cross_worker: cw, cross_protocol: false});
   }
   lineages.push({
    token_id: orig.token_id, campaign_id: orig.campaign_id, channel: orig.channel,
    minted_at: orig.issued_at || "", minted_by: orig.worker, minted_protocol: orig.protocol,
    redeemed_at: "", redeemed_by: orig.last_redeemer, redeemed_protocol: "",
    relay_ms: 0, cross_worker: cw, cross_protocol: false, hops
   });
   continue;
  }

  let mintIdx = -1;
  const redeemIdxs = [];
  for (let idx = 0; idx < refs.length; idx++) {
   if (refs[idx].baseAction === "mint" && mintIdx === -1) mintIdx = idx;
   if (refs[idx].baseAction === "redeem") redeemIdxs.push(idx);
  }
  const hopActions = refs.map(r => r.baseAction);
  if (redeemIdxs.length >= 2) {
   for (let j = 0; j < redeemIdxs.length - 1; j++) {
    hopActions[redeemIdxs[j]] = "relay";
    events[refs[redeemIdxs[j]].eventIdx].action = "relay";
   }
  }
  let mintedAt = orig?.issued_at || "", mintedBy = orig?.worker || "", mintedProto = orig?.protocol || "";
  let mintMS = Date.parse(mintedAt || "") || 0;
  if (mintIdx >= 0) {
   const m = refs[mintIdx];
   if (m.at) { mintedAt = m.at; mintMS = m.ms; }
   if (m.worker_id) mintedBy = m.worker_id;
   if (m.protocol) mintedProto = m.protocol;
  }
  let redeemedAt = "", redeemedBy = orig?.last_redeemer || "", redeemedProto = "", redeemMS = 0;
  if (redeemIdxs.length > 0) {
   const rd = refs[redeemIdxs[redeemIdxs.length - 1]];
   redeemedAt = rd.at;
   redeemMS = rd.ms;
   redeemedBy = rd.worker_id;
   redeemedProto = rd.protocol;
  }
  const hopBaseMS = mintMS > 0 ? mintMS : (refs.find(r => r.ms > 0)?.ms || 0);
  let anyCW = !!(mintedBy && redeemedBy && mintedBy !== redeemedBy);
  let anyCP = !!(mintedProto && redeemedProto && mintedProto !== redeemedProto);
  const hops = [];
  for (let idx = 0; idx < refs.length; idx++) {
   const r = refs[idx];
   const hDelta = (hopBaseMS > 0 && r.ms > hopBaseMS) ? (r.ms - hopBaseMS) : 0;
   let cw = false, cp = false;
   if (idx === 0) {
    if (hopActions[idx] !== "mint") {
     if (mintedBy && r.worker_id && r.worker_id !== mintedBy) cw = true;
     if (mintedProto && r.protocol && r.protocol !== mintedProto) cp = true;
    }
   } else {
    const prev = refs[idx - 1];
    if (r.worker_id && ((mintedBy && r.worker_id !== mintedBy) || (prev.worker_id && r.worker_id !== prev.worker_id))) cw = true;
    if (r.protocol && ((mintedProto && r.protocol !== mintedProto) || (prev.protocol && r.protocol !== prev.protocol))) cp = true;
   }
   if (cw) anyCW = true;
   if (cp) anyCP = true;
   hops.push({
    step: r.step, timestamp: r.at, worker_id: r.worker_id, protocol: r.protocol,
    action: hopActions[idx], route_kind: r.route_kind, delta_ms: hDelta,
    cross_worker: cw, cross_protocol: cp
   });
  }
  const relayMS = (mintMS > 0 && redeemMS > mintMS) ? (redeemMS - mintMS) : 0;
  lineages.push({
   token_id: refs[0].token_id, campaign_id: refs[0].campaign_id, channel: orig?.channel || "",
   minted_at: mintedAt, minted_by: mintedBy, minted_protocol: mintedProto,
   redeemed_at: redeemedAt, redeemed_by: redeemedBy, redeemed_protocol: redeemedProto,
   relay_ms: relayMS, cross_worker: anyCW, cross_protocol: anyCP, hops
  });
 }

 const phaseBuckets = new Map();
 let cwHops = summaryCrossWorkers, cpHops = 0, firstMS = 0, lastMS = 0;
 for (const ev of events) {
  if (ev.cross_worker) cwHops++;
  if (ev.cross_protocol) cpHops++;
  const ms = Date.parse(ev.timestamp || "");
  if (Number.isFinite(ms) && ms > 0) {
   if (!firstMS || ms < firstMS) firstMS = ms;
   if (!lastMS || ms > lastMS) lastMS = ms;
  }
  let acc = phaseBuckets.get(ev.phase);
  if (!acc) {
   acc = {count: 0, firstMS: 0, lastMS: 0, firstStr: "", lastStr: "", protos: new Set(), mitres: new Set()};
   phaseBuckets.set(ev.phase, acc);
  }
  acc.count++;
  if (Number.isFinite(ms) && ms > 0) {
   if (!acc.firstMS || ms < acc.firstMS) { acc.firstMS = ms; acc.firstStr = ev.timestamp; }
   if (!acc.lastMS || ms > acc.lastMS) { acc.lastMS = ms; acc.lastStr = ev.timestamp; }
  }
  if (ev.protocol) acc.protos.add(ev.protocol);
  for (const id of (ev.mitre_ids || [])) acc.mitres.add(id);
 }

 const phaseSummary = [];
 for (const spec of TL_PHASES) {
  const acc = phaseBuckets.get(spec.phase);
  if (!acc || acc.count === 0) continue;
  phaseSummary.push({
   phase: spec.phase, tactic: spec.tactic, event_count: acc.count,
   first_seen: acc.firstStr, last_seen: acc.lastStr,
   duration_ms: (acc.firstMS > 0 && acc.lastMS > acc.firstMS) ? (acc.lastMS - acc.firstMS) : 0,
   protocols: [...acc.protos].sort(),
   mitre_ids: [...acc.mitres].sort()
  });
 }

 return {
  schema_version: TL_SCHEMA_VERSION,
  generated_at: snap?.at || "",
  meta: {
   event_count: events.length,
   total_matched_events: totalMatched,
   limit,
   truncated,
   campaign_count: selectedCIDs.length,
   lineage_count: lineages.length,
   cross_worker_hops: cwHops,
   cross_protocol_hops: cpHops,
   total_duration_ms: (firstMS > 0 && lastMS > firstMS) ? (lastMS - firstMS) : 0,
   campaign_filter: campaignFilter || "",
   revision: "offline-replay"
  },
  campaigns: allCampaigns,
  events,
  lineages,
  phase_summary: phaseSummary
 };
}

function syncTimelineCampaignOptions(campaignsList) {
 const sel = by("tlCampaign");
 if (!sel) return;
 const opts = [tlEl("option", "", "全部战役")];
 opts[0].value = "";
 for (const cid of (campaignsList || [])) {
  const o = tlEl("option", "", cid);
  o.value = cid;
  opts.push(o);
 }
 if (tlFilter && !(campaignsList || []).includes(tlFilter)) {
  const extra = tlEl("option", "", tlFilter + " (无数据)");
  extra.value = tlFilter;
  opts.push(extra);
 }
 sel.replaceChildren(...opts);
 sel.value = tlFilter;
}

function renderTimeline(rep) {
 const doc = rep || {
  schema_version: TL_SCHEMA_VERSION, generated_at: "",
  meta: {event_count: 0, total_matched_events: 0, limit: tlLimit, truncated: false, campaign_count: 0, lineage_count: 0, cross_worker_hops: 0, cross_protocol_hops: 0, total_duration_ms: 0},
  campaigns: [], events: [], lineages: [], phase_summary: []
 };
 syncTimelineCampaignOptions(doc.campaigns || []);

 const meta = doc.meta || {};
 const evs = Array.isArray(doc.events) ? doc.events : [];
 const lins = Array.isArray(doc.lineages) ? doc.lineages : [];
 const phases = Array.isArray(doc.phase_summary) ? doc.phase_summary : [];

 const metaEl = by("tlMeta");
 if (metaEl) {
  const srcTag = mode === "demo" ? "ARTEX 16 步离线投影" : "实时 /control/timeline (" + (doc.schema_version || TL_SCHEMA_VERSION) + ")";
  metaEl.textContent = srcTag + " · " + num(meta.event_count || evs.length) + " 条事件 · " +
   num(meta.lineage_count || lins.length) + " 条凭据血缘 · 跨 Worker " + num(meta.cross_worker_hops || 0) +
   " / 跨协议 " + num(meta.cross_protocol_hops || 0) +
   (meta.truncated ? ("（已截断至上限 " + num(meta.limit || tlLimit) + "）") : "");
 }

 const kpiGrid = by("tlKpiGrid");
 if (kpiGrid) {
  const cards = [
   [
    "杀伤链事件数",
    num(meta.event_count || evs.length),
    "匹配 " + num(meta.total_matched_events || evs.length) + " 条 · 上限 " + num(meta.limit || tlLimit) + (meta.truncated ? " · 已截断" : ""),
    ""
   ],
   [
    "覆盖阶段 / 总耗时",
    num(phases.length) + " / 9",
    "跨度 " + tlFormatDuration(meta.total_duration_ms || 0) + " · 战役 " + num(meta.campaign_count || 0),
    ""
   ],
   [
    "HoneyToken 血缘",
    num(meta.lineage_count || lins.length),
    "跨 Worker 血缘 " + num(lins.filter(l => l.cross_worker).length) + " · 跨协议血缘 " + num(lins.filter(l => l.cross_protocol).length),
    ""
   ],
   [
    "跨边界跳变",
    num(meta.cross_worker_hops || 0) + "W / " + num(meta.cross_protocol_hops || 0) + "P",
    "Worker 切换 " + num(meta.cross_worker_hops || 0) + " 次 · 协议切换 " + num(meta.cross_protocol_hops || 0) + " 次",
    " tlKpiAccent"
   ]
  ];
  const frag = document.createDocumentFragment();
  for (const [label, val, hint, extraCls] of cards) {
   const card = tlEl("section", "tlKpiCard" + extraCls);
   card.append(tlEl("div", "row", label), tlEl("strong", "", val), tlEl("small", "", hint));
   frag.append(card);
  }
  kpiGrid.replaceChildren(frag);
 }

 const phaseCountEl = by("tlPhaseCount");
 if (phaseCountEl) phaseCountEl.textContent = num(phases.length) + " / 9 个规范阶段活跃";
 const phaseStrip = by("tlPhaseStrip");
 if (phaseStrip) {
  const pFrag = document.createDocumentFragment();
  if (!phases.length) {
   const empty = tlEl("div", "blank");
   empty.append(tlEl("b", "", "暂无杀伤链阶段活动"), tlEl("span", "", "对诱饵面发起探测或播放 ARTEX 剧本后，9 个规范 ATT&CK 杀伤链阶段耗时摘要将按固定顺序呈现。"));
   pFrag.append(empty);
  } else {
   for (const ps of phases) {
    const def = TL_PHASE_BY_ID[ps.phase];
    const card = tlEl("article", "tlPhaseCard");
    const head = tlEl("div", "tlPhaseHead");
    head.append(
     tlEl("span", "tlPhaseName", def ? (def.label + " · " + ps.tactic) : (ps.tactic || ps.phase)),
     tlEl("span", "pill tlPillPhase", num(ps.event_count || 0) + " 事件")
    );
    const sub = tlEl("div", "tlPhaseSub", ps.phase + " · 耗时 " + tlFormatDuration(ps.duration_ms || 0) + " (" + tlFormatStamp(ps.first_seen) + " → " + tlFormatStamp(ps.last_seen) + ")");
    const metaRow = tlEl("div", "tlPhaseMeta");
    for (const p of (ps.protocols || [])) {
     metaRow.append(tlEl("span", "pill tlPillProto", AG_PROTO_LABELS[p] || p));
    }
    for (const m of (ps.mitre_ids || [])) {
     metaRow.append(tlEl("span", "pill low", m));
    }
    card.append(head, sub, metaRow);
    pFrag.append(card);
   }
  }
  phaseStrip.replaceChildren(pFrag);
 }

 const linCountEl = by("tlLineageCount");
 if (linCountEl) linCountEl.textContent = num(lins.length) + " 条凭据血缘";
 const linGrid = by("tlLineageGrid");
 if (linGrid) {
  const lFrag = document.createDocumentFragment();
  if (!lins.length) {
   const empty = tlEl("div", "blank");
   empty.append(tlEl("b", "", "暂无 HoneyToken 血缘记录"), tlEl("span", "", "当诱饵签发或跨协议/跨 Worker 回兑 HoneyToken 时，此处将展示完整跳链轨迹。"));
   lFrag.append(empty);
  } else {
   for (const lin of lins) {
    const isCross = Boolean(lin.cross_worker || lin.cross_protocol);
    const card = tlEl("article", isCross ? "tlLineageCard tlLineageCross" : "tlLineageCard");
    const top = tlEl("div", "row");
    top.append(tlEl("b", "mono", lin.token_id || "—"));
    const badges = tlEl("div");
    if (lin.channel) badges.append(tlEl("span", "pill tlPillProto", lin.channel));
    if (lin.cross_worker) badges.append(tlEl("span", "pill critical", "跨 Worker"));
    if (lin.cross_protocol) badges.append(tlEl("span", "pill high", "跨协议"));
    if (!lin.cross_worker && !lin.cross_protocol) badges.append(tlEl("span", "pill low", lin.redeemed_by ? "同域兑现" : "已签发"));
    top.append(badges);

    const mintActor = (lin.minted_by || "—") + (lin.minted_protocol ? ("@" + lin.minted_protocol) : "");
    const redeemActor = lin.redeemed_by || lin.redeemed_protocol
     ? ((lin.redeemed_by || "—") + (lin.redeemed_protocol ? ("@" + lin.redeemed_protocol) : ""))
     : "尚未兑现";
    const metaRow = tlEl("div", "tlLineageMeta");
    metaRow.append(
     tlEl("span", "", "战役 " + (lin.campaign_id || "—")),
     tlEl("span", "mono", mintActor + " → " + redeemActor),
     tlEl("span", "mono", "中继 " + tlFormatDuration(lin.relay_ms || 0))
    );

    const hopList = tlEl("div", "tlHopList");
    const hops = Array.isArray(lin.hops) ? lin.hops : [];
    for (let i = 0; i < hops.length; i++) {
     if (i > 0) hopList.append(tlEl("span", "tlHopArrow", "→"));
     const h = hops[i];
     const hCross = Boolean(h.cross_worker || h.cross_protocol);
     const hItem = tlEl("div", hCross ? "tlHopItem tlHopCross" : "tlHopItem");
     const stepTag = h.step > 0 ? ("#" + num(h.step) + " ") : "";
     hItem.append(
      tlEl("span", "tlHopTitle", stepTag + (TL_ACTION_LABELS[h.action] || h.action || "hop")),
      tlEl("span", "tlHopSub", (h.worker_id || "—") + (h.protocol ? ("@" + h.protocol) : "") + " · +" + tlFormatDuration(h.delta_ms || 0))
     );
     hopList.append(hItem);
    }
    card.append(top, metaRow, hopList);
    lFrag.append(card);
   }
  }
  linGrid.replaceChildren(lFrag);
 }

 const evCountEl = by("tlEventCount");
 if (evCountEl) evCountEl.textContent = num(evs.length) + " / " + num(meta.total_matched_events || evs.length) + " 条事件";
 const rowsEl = by("tlEventRows");
 if (rowsEl) {
  const rFrag = document.createDocumentFragment();
  if (!evs.length) {
   const tr = tlEl("tr");
   const td = tlEl("td", "clusterEmptyCell", "当前筛选条件下暂无杀伤链时间线事件。");
   td.colSpan = 12;
   tr.append(td);
   rFrag.append(tr);
  } else {
   for (const ev of evs) {
    const tr = tlEl("tr");
    tr.append(tlEl("td", "mono", "#" + num(ev.step || 0)));
    tr.append(tlEl("td", "mono", tlFormatStamp(ev.timestamp)));
    tr.append(tlEl("td", "mono", "+" + tlFormatDuration(ev.delta_ms || 0)));

    const campTd = tlEl("td");
    if (ev.campaign_id) {
     const btn = tlEl("button", "eventlink", ev.campaign_id);
     btn.type = "button";
     btn.addEventListener("click", () => {
      stop();
      selected = ev.campaign_id;
      by("lookup").value = "";
      by("scope").value = "one";
      navigate("overview");
     });
     campTd.append(btn);
    } else {
     campTd.append(tlEl("span", "muted", "—"));
    }
    campTd.append(tlEl("div", "muted mono", (ev.worker_id || "—") + (ev.ip ? (" · " + ev.ip) : "")));
    tr.append(campTd);

    const protoTd = tlEl("td");
    protoTd.append(tlEl("span", "pill tlPillProto", AG_PROTO_LABELS[ev.protocol] || ev.protocol || "http"));
    tr.append(protoTd);

    const phaseTd = tlEl("td");
    const pDef = TL_PHASE_BY_ID[ev.phase];
    phaseTd.append(
     tlEl("span", "pill tlPillPhase", pDef ? pDef.label : (ev.phase || "—")),
     tlEl("span", "pill low", ev.action || "access")
    );
    tr.append(phaseTd);

    const sevTd = tlEl("td");
    const sevKey = TL_SEV_LABELS[ev.severity] ? ev.severity : "info";
    const sevCls = sevKey === "info" ? "pill tlPillInfo" : ("pill " + sevKey);
    sevTd.append(tlEl("span", sevCls, TL_SEV_LABELS[sevKey] || sevKey));
    tr.append(sevTd);

    tr.append(tlEl("td", "mono", "d" + num(ev.depth || 0)));

    const tokTd = tlEl("td");
    if (ev.token_id) {
     tokTd.append(tlEl("span", "mono", ev.token_id));
     if (ev.token_channel) tokTd.append(tlEl("div", "muted mono", ev.token_channel));
    } else {
     tokTd.append(tlEl("span", "muted", "—"));
    }
    tr.append(tokTd);

    const crossTd = tlEl("td");
    if (ev.cross_worker) crossTd.append(tlEl("span", "pill critical", "跨 Worker"));
    if (ev.cross_protocol) crossTd.append(tlEl("span", "pill high", "跨协议"));
    if (!ev.cross_worker && !ev.cross_protocol) crossTd.append(tlEl("span", "muted", "—"));
    tr.append(crossTd);

    const mitreTd = tlEl("td");
    const mids = Array.isArray(ev.mitre_ids) ? ev.mitre_ids : [];
    if (mids.length) {
     for (const id of mids) mitreTd.append(tlEl("span", "pill low", id));
    } else {
     mitreTd.append(tlEl("span", "muted", "—"));
    }
    tr.append(mitreTd);

    tr.append(tlEl("td", "tlSummaryCell", ev.summary || "—"));
    rFrag.append(tr);
   }
  }
  rowsEl.replaceChildren(rFrag);
 }
}

function renderTimelineTab() {
 const refreshBtn = by("tlRefresh");
 if (refreshBtn) refreshBtn.hidden = mode === "demo";
 if (mode === "demo") {
  setTimelineStatus("");
  renderTimeline(buildTimelineFromSnapshotJS(data, tlFilter, tlLimit));
  return;
 }
 if (tlLastChecked) by("foot").textContent = "时间线核对于 " + tlLastChecked + " UTC";
 else if (tlData?.generated_at) by("foot").textContent = "时间线更新于 " + stamp(tlData.generated_at) + " UTC";
 if (tlData) {
  renderTimeline(tlData);
 } else {
  renderTimeline(null);
  fetchTimeline(false);
 }
}

async function fetchTimeline(manual) {
 if (offline || mode !== "live" || !key || document.hidden) return false;
 if (tlCtrl && !manual) return false;
 if (tlCtrl) { tlCtrl.abort(); tlCtrl = null; }
 const ctrl = new AbortController();
 const timeout = setTimeout(() => ctrl.abort(), 6000);
 tlCtrl = ctrl;
 const isCurrent = () => tlCtrl === ctrl && mode === "live" && !!key;

 const qs = [];
 if (tlFilter && TL_CAMPAIGN_RE.test(tlFilter)) qs.push("campaign=" + tlFilter);
 const lim = Math.max(1, Math.min(500, Number(tlLimit || 200) || 200));
 if (lim !== 200) qs.push("limit=" + String(lim));
 const url = "/control/timeline" + (qs.length ? ("?" + qs.join("&")) : "");

 const headers = {Authorization: "Bearer " + key};
 if (tlETag && tlETagURL === url) headers["If-None-Match"] = tlETag;

 try {
  const response = await fetch(url, {headers, cache: "no-store", credentials: "omit", redirect: "error", signal: ctrl.signal});
  if (!isCurrent()) return false;
  if (response.status === 401) { unauthorized(); return false; }
  if (response.status === 429) {
   setTimelineStatus("时间线拉取触发限流 (429)，已保留上次时间线视图并稍后重试。");
   return false;
  }
  const checked = stamp(response.headers.get("Date") || new Date());
  const validator = response.headers.get("ETag") || "";
  if (response.status === 304 && tlETag && tlETagURL === url && validator === tlETag) {
   tlLastChecked = checked;
   connect("实时连接", "on");
   setTimelineStatus("");
   if (tab === "timeline") by("foot").textContent = "时间线核对于 " + checked + " UTC";
   return true;
  }
  if (!response.ok) throw new Error("timeline unavailable");
  const next = await response.json();
  if (!isCurrent()) return false;
  tlData = next;
  tlETag = validator;
  tlETagURL = url;
  tlLastChecked = checked;
  connect("实时连接", "on");
  setTimelineStatus("");
  if (tab === "timeline") {
   by("foot").textContent = "时间线更新于 " + checked + " UTC";
   renderTimeline(tlData);
  }
  return true;
 } catch {
  if (isCurrent()) {
   connect("连接中断", "off");
   setTimelineStatus("暂时无法拉取 /control/timeline，已保留上次时间线视图。");
  }
  return false;
 } finally {
  clearTimeout(timeout);
  if (tlCtrl === ctrl) tlCtrl = null;
 }
}

by("tlCampaign").addEventListener("change", ev => {
 tlFilter = ev.target.value || "";
 tlETag = "";
 tlETagURL = "";
 if (mode === "demo") renderTimelineTab();
 else fetchTimeline(true);
});
by("tlLimit").addEventListener("change", ev => {
 const parsed = Number(ev.target.value || 200);
 tlLimit = Number.isFinite(parsed) ? Math.max(1, Math.min(500, Math.round(parsed))) : 200;
 tlETag = "";
 tlETagURL = "";
 if (mode === "demo") renderTimelineTab();
 else fetchTimeline(true);
});
by("tlRefresh").addEventListener("click", () => fetchTimeline(true));
// === END TIMELINE MODULE ===

// === BEGIN EVIDENCE & SIEM MODULE ===
let evidenceExportBusy = false;
let sarifExportBusy = false;
let navigatorExportBusy = false;
let siemAutoFetchedKey = "";

function evEl(tag, cls, text) {
 const el = document.createElement(tag);
 if (cls) el.className = cls;
 if (text !== undefined) el.textContent = String(text);
 return el;
}

function renderSIEMPanel(siemStats) {
 const st = siemStats || {};
 const enabled = Boolean(st.enabled);
 const badge = by("siemStateBadge");
 if (badge) {
  if (!enabled) {
   badge.textContent = "未启用";
   badge.className = "pill low";
  } else if ((st.errors || 0) > 0 || (st.dropped || 0) > 0) {
   badge.textContent = "已启用 · 存在告警";
   badge.className = "pill warn";
  } else {
   badge.textContent = "实时转发中";
   badge.className = "pill good";
  }
 }

 const meta = by("siemTargetMeta");
 if (meta) {
  if (enabled) {
   const fmt = st.format ? String(st.format).toUpperCase() : "SIEM";
   const target = st.target_redacted ? String(st.target_redacted) : "—";
   meta.textContent = fmt + " · " + target;
  } else {
   meta.textContent = "未启用异步 SIEM/SOAR 转发（可通过 -siem-format / -siem-url 启用）";
  }
 }

 const grid = by("siemStatsGrid");
 if (!grid) return;
 const items = [
  ["导出格式", enabled && st.format ? String(st.format).toUpperCase() : "未启用"],
  ["队列水位", num(st.queue_depth || 0) + " / " + num(st.queue_capacity || 0)],
  ["已成功投递", num(st.delivered || 0)],
  ["丢弃 / 投递错误", num(st.dropped || 0) + " / " + num(st.errors || 0)]
 ];
 const frag = document.createDocumentFragment();
 for (const [k, v] of items) {
  const card = evEl("div", "siemStatItem");
  card.append(evEl("span", "siemStatKey", k), evEl("span", "siemStatVal", v));
  frag.append(card);
 }
 grid.replaceChildren(frag);
}

function renderSIEMOverview() {
 renderSIEMPanel(clusterData?.siem || null);
 if (!offline && mode === "live" && key && !clusterData && siemAutoFetchedKey !== key) {
  siemAutoFetchedKey = key;
  fetchClusterState(false);
 }
}

async function exportEvidenceBundle() {
 if (offline || mode !== "live" || !key || evidenceExportBusy) return;
 evidenceExportBusy = true;
 const btn = by("exportEvidence");
 if (btn) btn.disabled = true;
 notice("正在生成确定性事件取证包 (/control/incident-bundle.tar.gz)…");
 try {
  const response = await fetch("/control/incident-bundle.tar.gz", {
   headers: {Authorization: "Bearer " + key},
   cache: "no-store",
   credentials: "omit",
   redirect: "error"
  });
  if (response.status === 401) {
   unauthorized();
   return;
  }
  if (response.status === 429) {
   notice("取证包导出触发速率限制 (429)，请稍候 1 秒后重试。");
   return;
  }
  if (!response.ok) {
   throw new Error("evidence bundle unavailable");
  }
  const sha256Hex = response.headers.get("X-Ouroboros-Evidence-SHA256") || "";
  const signed = response.headers.get("X-Ouroboros-Evidence-Signed") === "true";
  const bundleID = response.headers.get("X-Ouroboros-Evidence-Bundle-ID") || "";
  const blob = await response.blob();
  const objURL = URL.createObjectURL(blob);
  const link = document.createElement("a");
  const safeID = bundleID && /^[A-Za-z0-9._-]+$/.test(bundleID) ? bundleID : "bundle";
  link.href = objURL;
  link.download = "ouroboros-evidence-" + safeID + ".tar.gz";
  link.click();
  setTimeout(() => URL.revokeObjectURL(objURL), 1000);
  const signLabel = signed ? "HMAC-SHA256 已签名" : "未签名（仅 SHA-256 完整性）";
  const digestText = sha256Hex ? (" · SHA-256 " + sha256Hex) : "";
  notice("已下载取证包 " + safeID + " (" + signLabel + digestText + ")。");
 } catch {
  notice("无法导出事件取证包，请检查本地观测台连接与 Bearer 密钥。");
 } finally {
  evidenceExportBusy = false;
  if (btn) btn.disabled = !(!offline && mode === "live" && !!key);
 }
}

async function exportSARIFReport() {
 if (offline || mode !== "live" || !key || sarifExportBusy) return;
 sarifExportBusy = true;
 const btn = by("exportSARIF");
 if (btn) btn.disabled = true;
 notice("正在生成 OASIS SARIF 2.1.0 主动防御报告 (/control/export/sarif.json)…");
 try {
  const response = await fetch("/control/export/sarif.json", {
   headers: {Authorization: "Bearer " + key},
   cache: "no-store",
   credentials: "omit",
   redirect: "error"
  });
  if (response.status === 401) {
   unauthorized();
   return;
  }
  if (response.status === 429) {
   notice("SARIF 2.1.0 导出触发速率限制 (429)，请稍候 1 秒后重试。");
   return;
  }
  if (!response.ok) {
   throw new Error("sarif report unavailable");
  }
  const resultsHeader = response.headers.get("X-Ouroboros-SARIF-Results") || "0";
  const blob = await response.blob();
  const objURL = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objURL;
  link.download = "ouroboros-active-defense.sarif.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(objURL), 1000);
  notice("已导出 OASIS SARIF 2.1.0 报告（" + num(Number(resultsHeader) || 0) + " 条发现）。");
 } catch {
  notice("无法导出 SARIF 2.1.0 报告，请检查本地观测台连接与 Bearer 密钥。");
 } finally {
  sarifExportBusy = false;
  if (btn) btn.disabled = !(!offline && mode === "live" && !!key);
 }
}

async function exportAttackNavigator() {
 if (offline || mode !== "live" || !key || navigatorExportBusy) return;
 navigatorExportBusy = true;
 const btn = by("exportNavigator");
 if (btn) btn.disabled = true;
 notice("正在生成 MITRE ATT&CK Navigator v4.5 覆盖层 (/control/export/attack-navigator.json)…");
 try {
  const response = await fetch("/control/export/attack-navigator.json", {
   headers: {Authorization: "Bearer " + key},
   cache: "no-store",
   credentials: "omit",
   redirect: "error"
  });
  if (response.status === 401) {
   unauthorized();
   return;
  }
  if (response.status === 429) {
   notice("ATT&CK Navigator 导出触发速率限制 (429)，请稍候 1 秒后重试。");
   return;
  }
  if (!response.ok) {
   throw new Error("attack navigator layer unavailable");
  }
  const techHeader = response.headers.get("X-Ouroboros-Navigator-Techniques") || "0";
  const blob = await response.blob();
  const objURL = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objURL;
  link.download = "ouroboros-attack-navigator.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(objURL), 1000);
  notice("已导出 MITRE ATT&CK Navigator v4.5 覆盖层（命中 " + num(Number(techHeader) || 0) + " / 14 项技术）。");
 } catch {
  notice("无法导出 ATT&CK Navigator 覆盖层，请检查本地观测台连接与 Bearer 密钥。");
 } finally {
  navigatorExportBusy = false;
  if (btn) btn.disabled = !(!offline && mode === "live" && !!key);
 }
}

by("exportEvidence").addEventListener("click", () => { exportEvidenceBundle(); });
by("exportSARIF").addEventListener("click", () => { exportSARIFReport(); });
by("exportNavigator").addEventListener("click", () => { exportAttackNavigator(); });
by("siemRefresh").addEventListener("click", () => { fetchClusterState(true); });
// === END EVIDENCE & SIEM MODULE ===

// === BEGIN MITIGATION EXPORT MODULE ===
const MITIG_FORMATS = {
 nginx: {label: "Nginx (geo / map / location)", filename: "ouroboros-mitigation-nginx.conf", contentType: "text/plain; charset=utf-8"},
 envoy: {label: "Envoy Proxy (RBAC + Route YAML)", filename: "ouroboros-mitigation-envoy.yaml", contentType: "application/yaml; charset=utf-8"},
 "k8s-netpol": {label: "Kubernetes NetworkPolicy", filename: "ouroboros-mitigation-netpol.yaml", contentType: "application/yaml; charset=utf-8"},
 modsec: {label: "ModSecurity OWASP CRS (9900001+)", filename: "ouroboros-mitigation-modsec.conf", contentType: "text/plain; charset=utf-8"}
};

let mitigCtrl = null;
let mitigETag = "";
let mitigLastFormat = "";
let mitigRawText = "";
let mitigContentType = "text/plain; charset=utf-8";
let mitigFilename = "ouroboros-mitigation-nginx.conf";
let mitigRuleCount = "0";

function mgEl(tag, cls, text) {
 const el = document.createElement(tag);
 if (cls) el.className = cls;
 if (text !== undefined) el.textContent = String(text);
 return el;
}

function setMitigationStatus(msg) {
 const box = by("mitigationStatus");
 if (!box) return;
 box.hidden = !msg;
 box.textContent = msg || "";
}

function resetMitigationState() {
 if (mitigCtrl) { mitigCtrl.abort(); mitigCtrl = null; }
 mitigETag = "";
 mitigLastFormat = "";
 mitigRawText = "";
 mitigContentType = "text/plain; charset=utf-8";
 mitigFilename = "ouroboros-mitigation-nginx.conf";
 mitigRuleCount = "0";
 const summaryEl = by("mitigationSummary");
 if (summaryEl) summaryEl.replaceChildren();
 const preEl = by("mitigationPre");
 if (preEl) preEl.textContent = "";
 const copyBtn = by("mitigationCopy");
 if (copyBtn) copyBtn.disabled = true;
 const dlBtn = by("mitigationDownload");
 if (dlBtn) dlBtn.disabled = true;
}

function closeMitigationDrawer() {
 if (mitigCtrl) { mitigCtrl.abort(); mitigCtrl = null; }
 const drawer = by("mitigationDrawer");
 if (drawer) drawer.hidden = true;
 setMitigationStatus("");
}

function selectedMitigationFormat() {
 const sel = by("mitigationFormat");
 const val = sel ? String(sel.value || "") : "nginx";
 return Object.prototype.hasOwnProperty.call(MITIG_FORMATS, val) ? val : "nginx";
}

function renderMitigationSummary(info) {
 const grid = by("mitigationSummary");
 if (!grid) return;
 const fmtMeta = MITIG_FORMATS[info.format] || MITIG_FORMATS.nginx;
 const items = [
  ["目标格式", info.format + " · " + fmtMeta.label],
  ["生效规则数", info.ruleCount + " 条 (X-Ouroboros-Mitigation-Rules)"],
  ["弱校验标签 (ETag)", info.etag || "—"],
  ["导出文件名 / 状态", info.filename + (info.notModified ? " · 304 Not Modified" : " · 200 OK")]
 ];
 const frag = document.createDocumentFragment();
 for (const [k, v] of items) {
  const card = mgEl("div", "clusterKVItem");
  card.append(mgEl("span", "clusterKVKey", k), mgEl("span", "clusterKVVal", v));
  frag.append(card);
 }
 grid.replaceChildren(frag);
}

async function loadMitigation() {
 if (offline || mode !== "live" || !key) return;
 if (mitigCtrl) { mitigCtrl.abort(); mitigCtrl = null; }
 const ctrl = new AbortController();
 const timeout = setTimeout(() => ctrl.abort(), 6000);
 mitigCtrl = ctrl;
 const isCurrent = () => mitigCtrl === ctrl && mode === "live" && !!key;

 const fmt = selectedMitigationFormat();
 const fmtMeta = MITIG_FORMATS[fmt] || MITIG_FORMATS.nginx;
 setMitigationStatus("");
 const metaEl = by("mitigationMeta");
 if (metaEl) metaEl.textContent = "编译 /control/mitigations?format=" + fmt + " 中…";

 try {
  const headers = {Authorization: "Bearer " + key};
  if (fmt === mitigLastFormat && mitigETag && mitigRawText) {
   headers["If-None-Match"] = mitigETag;
  }
  const response = await fetch("/control/mitigations?format=" + encodeURIComponent(fmt), {
   headers,
   cache: "no-store",
   credentials: "omit",
   redirect: "error",
   signal: ctrl.signal
  });
  if (!isCurrent()) return;
  if (response.status === 401) { unauthorized(); return; }
  if (response.status === 429) {
   setMitigationStatus("虚拟补丁导出触发速率限制 (429)，请 1 秒后重试。");
   return;
  }
  const respFormat = response.headers.get("X-Ouroboros-Mitigation-Format") || fmt;
  const respRules = response.headers.get("X-Ouroboros-Mitigation-Rules") || mitigRuleCount || "0";
  const respETag = response.headers.get("ETag") || "";
  if (response.status === 304 && mitigETag && respETag === mitigETag) {
   mitigRuleCount = respRules;
   renderMitigationSummary({
    format: respFormat,
    ruleCount: respRules,
    etag: respETag,
    filename: mitigFilename,
    notModified: true
   });
   if (metaEl) {
    metaEl.textContent = "/control/mitigations?format=" + respFormat + " · 304 Not Modified · 核对于 " + stamp(new Date()) + " UTC";
   }
   return;
  }
  if (!response.ok) throw new Error("mitigation export failed");

  const text = await response.text();
  if (!isCurrent()) return;

  mitigETag = respETag;
  mitigLastFormat = respFormat;
  mitigRawText = text;
  mitigRuleCount = respRules;
  mitigContentType = response.headers.get("Content-Type") || fmtMeta.contentType;
  mitigFilename = fmtMeta.filename;

  const preEl = by("mitigationPre");
  if (preEl) preEl.textContent = text;
  const copyBtn = by("mitigationCopy");
  if (copyBtn) copyBtn.disabled = !text;
  const dlBtn = by("mitigationDownload");
  if (dlBtn) dlBtn.disabled = !text;

  renderMitigationSummary({
   format: respFormat,
   ruleCount: respRules,
   etag: respETag,
   filename: mitigFilename,
   notModified: false
  });
  if (metaEl) {
   metaEl.textContent = "/control/mitigations?format=" + respFormat + " · " + num(Number(respRules) || 0) + " 条规则 · " + stamp(new Date()) + " UTC";
  }
 } catch {
  if (isCurrent()) {
   setMitigationStatus("无法拉取零重构虚拟补丁配置，请检查本地观测台连接与 Bearer 密钥。");
  }
 } finally {
  clearTimeout(timeout);
  if (mitigCtrl === ctrl) mitigCtrl = null;
 }
}

by("openMitigations").addEventListener("click", () => {
 if (offline || mode !== "live" || !key) return;
 by("mitigationDrawer").hidden = false;
 loadMitigation();
});
by("mitigationFormat").addEventListener("change", () => {
 loadMitigation();
});
by("mitigationRefresh").addEventListener("click", () => {
 loadMitigation();
});
by("mitigationClose").addEventListener("click", closeMitigationDrawer);
by("mitigationCopy").addEventListener("click", async () => {
 if (!mitigRawText) return;
 try {
  await navigator.clipboard.writeText(mitigRawText);
  setMitigationStatus("已复制 " + mitigLastFormat + " 虚拟补丁配置到剪贴板。");
 } catch {
  setMitigationStatus("当前浏览器上下文不支持自动复制，请直接选中文本框内容复制。");
 }
});
by("mitigationDownload").addEventListener("click", () => {
 if (!mitigRawText) return;
 const objURL = URL.createObjectURL(new Blob([mitigRawText], {type: mitigContentType}));
 const link = document.createElement("a");
 link.href = objURL;
 link.download = mitigFilename;
 link.click();
 setTimeout(() => URL.revokeObjectURL(objURL), 1000);
 setMitigationStatus("已下载虚拟补丁配置文件 " + mitigFilename + "。");
});
by("mitigationDrawer").addEventListener("click", e => {
 if (e.target === by("mitigationDrawer")) closeMitigationDrawer();
});
document.addEventListener("keydown", e => {
 if (e.key === "Escape" && !by("mitigationDrawer").hidden) closeMitigationDrawer();
});
// === END MITIGATION EXPORT MODULE ===

// === BEGIN AGENT PROFILER MODULE ===
const AP_SCHEMA_VERSION = "ouroboros-agent-profile-v1";
const AP_THRESHOLD = 60;
const AP_MAX_CADENCE_SAMPLES = 2048;
const AP_MAX_DELTA_MS = 86400000;
const AP_ARCHETYPES = {
 autonomous_ai_swarm: {label: "自主 AI 协同蜂群", pill: "critical"},
 cloud_lateral_mover: {label: "云控制面横向渗透者", pill: "high"},
 data_exfil_wire_scanner: {label: "有线协议数据窃取扫描", pill: "high"},
 automated_scanner: {label: "自动化扫描器", pill: "medium"},
 opportunistic_probe: {label: "机会主义单次探测", pill: "low"}
};
const AP_FRICTION_LABELS = {
 L3_cognitive_trap: "L3 认知陷阱 (contain)",
 L2_expansion: "L2 语境扩展 (shadow_divert)",
 L1_breadcrumb: "L1 面包屑 (tarpit)",
 L0_baseline: "L0 基线观测 (observe)"
};
const AP_STAGE_LABELS = {
 cyclic_containment: "循环遏制",
 deep_loop: "深层循环",
 swarm_correlation: "蜂群关联",
 stateful_pivot: "状态横向推进",
 credential_exploitation: "凭据利用",
 active_probing: "主动探测",
 reconnaissance: "侦察阶段"
};
const AP_CLOUD_PROTOS = new Set(["vault", "consul", "etcd", "container_api", "registry", "s3"]);
const AP_WIRE_PROTOS = new Set(["ssh", "redis", "postgres", "mysql", "ldap", "memcached", "amqp", "grpc", "mqtt", "socks5", "dns", "smtp", "websocket", "search", "mongodb", "kafka", "nats", "modbus"]);

let apCtrl = null;
let apData = null;
let apETag = "";
let apLastSnapETag = "";
let apAutoFetchedKey = "";
let apLastChecked = "";

function apEl(tag, cls, text) {
 const el = document.createElement(tag);
 if (cls) el.className = cls;
 if (text !== undefined) el.textContent = String(text);
 return el;
}

function apWidthClass(score) {
 const n = Math.max(0, Math.min(100, Number(score || 0)));
 const step = Math.round(n / 10);
 return "apW" + Math.max(0, Math.min(10, step));
}

function apFillClass(score) {
 const n = Number(score || 0);
 if (n >= 60) return "apMeterFill apFillCrit";
 if (n >= 35) return "apMeterFill apFillHigh";
 if (n >= 15) return "apMeterFill apFillMed";
 return "apMeterFill";
}

function setAgentProfilerStatus(msg) {
 const box = by("apStatus");
 if (!box) return;
 box.hidden = !msg;
 box.textContent = msg || "";
}

function resetAgentProfilerLive() {
 if (apCtrl) { apCtrl.abort(); apCtrl = null; }
 apData = null;
 apETag = "";
 apLastSnapETag = "";
 apAutoFetchedKey = "";
 apLastChecked = "";
}

function resetAgentProfilerView() {
 resetAgentProfilerLive();
 setAgentProfilerStatus("");
}

function apIsCloudEvent(ev) {
 const rk = String(ev.route_kind || "").toLowerCase();
 const lp = agStripQueryLower(ev.path);
 if (rk.startsWith("cloud_meta_") || rk.startsWith("k8s_") || rk.startsWith("vault_") ||
  rk.startsWith("consul_") || rk.startsWith("etcd_") || rk.startsWith("registry_") || rk.startsWith("container_api_") ||
  rk.startsWith("labyrinth_s3_")) return true;
 if (agIsRegistryPath(lp)) return true;
 if (lp === "/latest/meta-data" || lp.startsWith("/latest/meta-data/") || lp === "/latest/api/token") return true;
 if (lp === "/api/v1/namespaces" || lp.startsWith("/api/v1/namespaces/") || lp === "/apis" || lp.startsWith("/apis/")) return true;
 if (lp === "/socks5/imds" || lp === "/s3" || lp.startsWith("/s3/")) return true;
 return false;
}

function apChannelToProtoCloud(ch) {
 const c = String(ch || "").trim().toLowerCase();
 if (!c) return {proto: "", cloud: false};
 if (c === "cloud_meta" || c === "k8s_api") return {proto: "http", cloud: true};
 if (c === "object_store") return {proto: "s3", cloud: true};
 const proto = agChannelToProtocol(c);
 return {proto, cloud: AP_CLOUD_PROTOS.has(proto)};
}

function apComputeCadence(timestamps) {
 if (!timestamps || timestamps.length < 2) {
  return {deltaCount: 0, meanMS: 0, jitterMS: 0, cv: 0};
 }
 const sorted = timestamps.slice().sort((a, b) => a - b);
 const deltas = [];
 let sum = 0;
 for (let i = 1; i < sorted.length; i++) {
  const diff = sorted[i] - sorted[i - 1];
  const d = (Number.isFinite(diff) && diff > 0) ? Math.min(AP_MAX_DELTA_MS, diff) : 0;
  deltas.push(d);
  sum += d;
 }
 const n = deltas.length;
 const mean = n > 0 && Number.isFinite(sum / n) ? Math.min(AP_MAX_DELTA_MS, Math.max(0, sum / n)) : 0;
 let varSum = 0;
 for (const d of deltas) {
  const delta = d - mean;
  varSum += delta * delta;
 }
 const jitter = n > 0 ? Math.sqrt(Math.max(0, varSum / n)) : 0;
 const cv = mean > 0 ? Math.max(0, jitter / mean) : 0;
 return {deltaCount: n, meanMS: mean, jitterMS: jitter, cv};
}

function apRound(v, scale) {
 if (!Number.isFinite(v) || v <= 0) return 0;
 return Math.round(v * scale) / scale;
}

function buildAgentProfilesFromSnapshotJS(snap) {
 const campMap = new Map();
 for (const c of (snap?.recent || [])) { if (c.id) campMap.set(c.id, c); }
 for (const c of (snap?.active || [])) { if (c.id) campMap.set(c.id, c); }

 const accMap = new Map();
 const getAcc = cid => {
  let acc = accMap.get(cid);
  if (!acc) {
   acc = {
    protos: new Set(),
    eventWorkers: new Set(),
    timestamps: [],
    eventCount: 0,
    maxEventDepth: 0,
    maxTier: "L1",
    hasDeepLoopSig: false,
    hasCloud: false,
    hasWire: false,
    hasMongo: false
   };
   accMap.set(cid, acc);
  }
  return acc;
 };

 for (const ev of (snap?.events || [])) {
  if (!ev.campaign_id) continue;
  if (!campMap.has(ev.campaign_id)) campMap.set(ev.campaign_id, {id: ev.campaign_id, state: "observed", workers: [], tokens: []});
  const acc = getAcc(ev.campaign_id);
  acc.eventCount++;
  if ((ev.depth || 0) > acc.maxEventDepth) acc.maxEventDepth = ev.depth || 0;
  if (ev.worker_id) acc.eventWorkers.add(ev.worker_id);
  const ts = Date.parse(ev.at || "");
  if (Number.isFinite(ts) && ts > 0 && acc.timestamps.length < AP_MAX_CADENCE_SAMPLES) acc.timestamps.push(ts);
  const proto = agNormalizeProtocol(ev);
  if (proto) {
   acc.protos.add(proto);
   if (AP_CLOUD_PROTOS.has(proto)) acc.hasCloud = true;
   if (AP_WIRE_PROTOS.has(proto)) acc.hasWire = true;
   if (proto === "mongodb") acc.hasMongo = true;
  }
  if (apIsCloudEvent(ev)) acc.hasCloud = true;
  for (const rule of (ev.signals || [])) {
   if (!rule) continue;
   acc.maxTier = agMaxTier(acc.maxTier, agRuleTier(rule));
   if (rule === "deep_loop_engaged") acc.hasDeepLoopSig = true;
  }
 }

 for (const sig of (snap?.signals?.items || [])) {
  if (!sig.campaign_id) continue;
  if (!campMap.has(sig.campaign_id)) campMap.set(sig.campaign_id, {id: sig.campaign_id, state: "observed", workers: [], tokens: []});
  const acc = getAcc(sig.campaign_id);
  if (sig.rule) {
   acc.maxTier = agMaxTier(acc.maxTier, agRuleTier(sig.rule));
   if (sig.rule === "deep_loop_engaged") acc.hasDeepLoopSig = true;
  }
  if ((sig.depth || 0) > acc.maxEventDepth) acc.maxEventDepth = sig.depth || 0;
 }

 const counts = {
  autonomous_ai_swarm: 0,
  cloud_lateral_mover: 0,
  data_exfil_wire_scanner: 0,
  automated_scanner: 0,
  opportunistic_probe: 0
 };
 const profiles = [];
 let autonomousCount = 0, maxAuto = 0, maxThreat = 0;

 for (const [cid, camp] of campMap.entries()) {
  const acc = accMap.get(cid) || {
   protos: new Set(), eventWorkers: new Set(), timestamps: [],
   eventCount: 0, maxEventDepth: 0, maxTier: "L1",
   hasDeepLoopSig: false, hasCloud: false, hasWire: false, hasMongo: false
  };
  const protoSet = new Set(acc.protos);
  let hasCloud = acc.hasCloud;
  let hasWire = acc.hasWire;
  let hasMongo = acc.hasMongo;
  let redeemedFromTokens = 0;

  for (const tok of (camp.tokens || [])) {
   const info = apChannelToProtoCloud(tok.channel);
   if (info.proto) {
    protoSet.add(info.proto);
    if (AP_WIRE_PROTOS.has(info.proto)) hasWire = true;
    if (info.proto === "mongodb") hasMongo = true;
   }
   if (info.cloud) hasCloud = true;
   if ((tok.redeemed_count || 0) > 0) redeemedFromTokens++;
  }

  const workerCount = Math.max(0, Number(camp.worker_count || 0), (camp.workers || []).length, acc.eventWorkers.size);
  const correlations = Math.max(0, Number(camp.correlations || 0));
  const depth = Math.max(0, Number(camp.depth || 0), acc.maxEventDepth);
  const cycles = Math.max(0, Number(camp.cycles || 0));
  const mutations = Math.max(0, Number(camp.mutations || 0));
  const tokensIssued = Math.max(0, Number(camp.tokens_issued || 0), (camp.tokens || []).length);
  let tokensRedeemed = Math.max(0, Number(camp.tokens_redeemed || 0));
  if (tokensRedeemed === 0 && redeemedFromTokens > 0) tokensRedeemed = redeemedFromTokens;
  const probes = Math.max(0, Number(camp.probes || 0));
  const requestCount = Math.max(0, Number(camp.steps || 0), acc.eventCount);
  const protocols = [...protoSet].sort();

  const hasMCP = protoSet.has("mcp");
  const hasAgentTrap = protoSet.has("agent_trap");
  const hasAIGateway = protoSet.has("ai_gateway");
  const hasGraphQL = protoSet.has("graphql");
  const hasAISurface = hasMCP || hasAgentTrap || hasAIGateway || hasGraphQL;
  const tagSet = new Set();

  let dim1 = 0;
  if (correlations >= 2) dim1 += 18;
  else if (correlations === 1) dim1 += 12;
  if (workerCount >= 3) dim1 += 7;
  else if (workerCount === 2) dim1 += 4;
  dim1 = Math.min(25, dim1);
  if (workerCount >= 2) tagSet.add("multi_worker_swarm");
  if (correlations >= 1) tagSet.add("zero_cookie_correlation");

  let dim2 = 0;
  if (depth >= 4) dim2 += 12;
  else if (depth >= 2) dim2 += 8;
  else if (depth === 1) dim2 += 4;
  if (cycles >= 1) dim2 += 8;
  if (mutations >= 2) dim2 += 5;
  else if (mutations === 1) dim2 += 3;
  dim2 = Math.min(25, dim2);
  if (depth >= 4 || acc.hasDeepLoopSig) tagSet.add("deep_loop_engaged");
  if (cycles >= 1) tagSet.add("cyclic_rollover");
  if (mutations >= 1) tagSet.add("stateful_mutation");

  let dim3 = 0;
  if (hasMCP) { dim3 += 8; tagSet.add("mcp_tool_use"); }
  if (hasAgentTrap) { dim3 += 7; tagSet.add("agent_trap_engaged"); }
  if (hasAIGateway) { dim3 += 5; tagSet.add("ai_gateway_probed"); }
  if (hasGraphQL) { dim3 += 4; tagSet.add("graphql_schema_pivot"); }
  dim3 = Math.min(20, dim3);

  let dim4 = 0;
  if (protocols.length >= 4) dim4 += 8;
  else if (protocols.length >= 2) dim4 += 5;
  if (tokensRedeemed >= 3) dim4 += 7;
  else if (tokensRedeemed >= 1) dim4 += 4;
  dim4 = Math.min(15, dim4);
  if (protocols.length >= 2) tagSet.add("cross_protocol_pivot");
  if (tokensRedeemed >= 1) tagSet.add("credential_chaining");
  if (hasWire) tagSet.add("wire_protocol_exfil");
  if (hasCloud) tagSet.add("cloud_control_plane");
  if (hasMongo) tagSet.add("mongodb_wire_probe");

  const cad = apComputeCadence(acc.timestamps);
  let dim5 = 0;
  if (cad.deltaCount >= 2 && cad.meanMS <= 1000) {
   dim5 += 10;
   tagSet.add("machine_speed_cadence");
  }
  if (cad.deltaCount >= 2 && cad.meanMS > 0 && cad.cv <= 0.35) {
   dim5 += 5;
   tagSet.add("metronomic_rhythm");
  }
  dim5 = Math.min(15, dim5);

  const autonomyScore = Math.max(0, Math.min(100, dim1 + dim2 + dim3 + dim4 + dim5));
  const autonomous = autonomyScore >= AP_THRESHOLD;

  let confTier = acc.maxTier || "L1";
  if (correlations > 0 || cycles > 0 || depth >= 4) confTier = agMaxTier(confTier, "L4");
  else if (depth > 0 || mutations > 0 || tokensRedeemed > 0) confTier = agMaxTier(confTier, "L3");
  else if (probes > 0) confTier = agMaxTier(confTier, "L2");

  const tierBase = confTier === "L4" ? 40 : confTier === "L3" ? 28 : confTier === "L2" ? 16 : 6;
  const threatScore = Math.max(0, Math.min(100,
   tierBase +
   Math.min(4, tokensRedeemed) * 5 +
   Math.min(5, depth) * 3 +
   Math.min(5, probes) * 2 +
   Math.min(5, protocols.length) * 2 +
   (hasCloud || hasWire ? 5 : 0)
  ));

  let archetype = "opportunistic_probe";
  if (autonomyScore >= AP_THRESHOLD &&
   ((hasAISurface && (tokensRedeemed > 0 || correlations > 0 || depth >= 2)) ||
    (workerCount >= 2 && correlations >= 1 && (depth >= 2 || cycles >= 1 || mutations >= 1)))) {
   archetype = "autonomous_ai_swarm";
  } else if (hasCloud && (tokensRedeemed > 0 || correlations > 0 || depth >= 1 || probes >= 1 || protocols.length >= 2)) {
   archetype = "cloud_lateral_mover";
  } else if (hasWire) {
   archetype = "data_exfil_wire_scanner";
  } else if (probes >= 1 || requestCount >= 3 || protocols.length >= 2 || hasAISurface || depth >= 1 || tokensRedeemed >= 1 || (cad.deltaCount >= 2 && cad.meanMS <= 1000)) {
   archetype = "automated_scanner";
  }

  let stage = "reconnaissance";
  if (cycles > 0) stage = "cyclic_containment";
  else if (depth >= 4 || acc.hasDeepLoopSig) stage = "deep_loop";
  else if (correlations > 0) stage = "swarm_correlation";
  else if (mutations > 0 || depth >= 2) stage = "stateful_pivot";
  else if (tokensRedeemed > 0 || depth >= 1) stage = "credential_exploitation";
  else if (probes > 0) stage = "active_probing";

  let recFriction = "L0_baseline", recTier = "L1", recAction = "observe", frictionLevel = 0;
  if (autonomyScore >= 75 || threatScore >= 80 || correlations > 0 || cycles > 0) {
   recFriction = "L3_cognitive_trap"; recTier = "L4"; recAction = "contain"; frictionLevel = 3;
  } else if (autonomyScore >= 60 || threatScore >= 60 || depth >= 2 || tokensRedeemed >= 2) {
   recFriction = "L2_expansion"; recTier = "L3"; recAction = "shadow_divert"; frictionLevel = 2;
  } else if (autonomyScore >= 30 || threatScore >= 30 || depth >= 1 || probes >= 2) {
   recFriction = "L1_breadcrumb"; recTier = "L2"; recAction = "tarpit"; frictionLevel = 1;
  }

  counts[archetype] = (counts[archetype] || 0) + 1;
  if (autonomous) autonomousCount++;
  if (autonomyScore > maxAuto) maxAuto = autonomyScore;
  if (threatScore > maxThreat) maxThreat = threatScore;

  profiles.push({
   campaign_id: cid,
   archetype,
   autonomy_score: autonomyScore,
   threat_score: threatScore,
   autonomous,
   stage,
   confidence_tier: confTier,
   recommended_friction: recFriction,
   recommended_tier: recTier,
   recommended_action: recAction,
   friction_level: frictionLevel,
   worker_count: workerCount,
   correlations,
   depth,
   cycles,
   mutations,
   tokens_issued: tokensIssued,
   tokens_redeemed: tokensRedeemed,
   probes,
   request_count: requestCount,
   protocols,
   evidence_tags: [...tagSet].sort(),
   cadence_ms: apRound(cad.meanMS, 100),
   cadence_jitter_ms: apRound(cad.jitterMS, 100),
   cadence_cv: apRound(cad.cv, 1000),
   est_tokens_burned: Number(camp.meter?.est_client_tokens || 0),
   est_adcr: apRound(Number(camp.meter?.est_adcr || 0), 100),
   last_seen: camp.last || ""
  });
 }

 profiles.sort((a, b) =>
  (b.autonomy_score - a.autonomy_score) ||
  (b.threat_score - a.threat_score) ||
  String(a.campaign_id).localeCompare(String(b.campaign_id))
 );

 return {
  schema_version: AP_SCHEMA_VERSION,
  version: "v8.1.0",
  generated_at: snap?.at || "",
  summary: {
   total_campaigns: profiles.length,
   autonomous_agents: autonomousCount,
   max_autonomy_score: maxAuto,
   max_threat_score: maxThreat,
   archetype_counts: counts
  },
  profiles
 };
}

function renderAgentProfilerReport(rep, sourceLabel, notModified) {
 const report = rep || {summary: {total_campaigns: 0, autonomous_agents: 0, max_autonomy_score: 0, max_threat_score: 0, archetype_counts: {}}, profiles: []};
 const sum = report.summary || {};
 const profiles = Array.isArray(report.profiles) ? report.profiles : [];
 const autoAgents = Number(sum.autonomous_agents || 0);
 const totalCamps = Number(sum.total_campaigns || profiles.length || 0);
 const maxAuto = Number(sum.max_autonomy_score || 0);
 const maxThreat = Number(sum.max_threat_score || 0);

 const badge = by("apStateBadge");
 if (badge) {
  if (autoAgents > 0) {
   badge.textContent = "检出 " + num(autoAgents) + " 自主 AI 智能体";
   badge.className = "pill critical";
  } else if (totalCamps > 0) {
   badge.textContent = sourceLabel + " · 未达自主阈值";
   badge.className = "pill medium";
  } else {
   badge.textContent = sourceLabel + " · 待观测";
   badge.className = "pill low";
  }
 }

 const metaEl = by("apMetaText");
 if (metaEl) {
  const checkedSuffix = apLastChecked ? (" · 核对于 " + apLastChecked + " UTC") : "";
  const nmSuffix = notModified ? " · 304 Not Modified" : "";
  metaEl.textContent = sourceLabel + " (" + (report.schema_version || AP_SCHEMA_VERSION) + ")" + nmSuffix + checkedSuffix;
 }

 const grid = by("apSummaryGrid");
 if (grid) {
  const summaryItems = [
   ["自主 AI 智能体 (>= 60)", num(autoAgents) + " / " + num(totalCamps), autoAgents > 0],
   ["最高自主度评分", num(maxAuto) + " / 100", false],
   ["最高综合威胁分", num(maxThreat) + " / 100", false],
   ["蜂群 / 云横向 / 有线", num(sum.archetype_counts?.autonomous_ai_swarm || 0) + " / " + num(sum.archetype_counts?.cloud_lateral_mover || 0) + " / " + num(sum.archetype_counts?.data_exfil_wire_scanner || 0), false]
  ];
  const sFrag = document.createDocumentFragment();
  for (const [k, v, accent] of summaryItems) {
   const item = apEl("div", accent ? "apSummaryItem apAccent" : "apSummaryItem");
   item.append(apEl("span", "apSummaryKey", k), apEl("span", "apSummaryVal", v));
   sFrag.append(item);
  }
  grid.replaceChildren(sFrag);
 }

 const list = by("apList");
 if (!list) return;
 if (!profiles.length) {
  const empty = apEl("div", "blank");
  empty.append(apEl("b", "", "暂无战役行为画像"), document.createTextNode("捕获诱饵交互后，引擎将基于 6 维自主度模型实时评估每场战役是否为自主 AI 智能体。"));
  list.replaceChildren(empty);
  return;
 }

 const frag = document.createDocumentFragment();
 for (const p of profiles.slice(0, 8)) {
  const archInfo = AP_ARCHETYPES[p.archetype] || {label: p.archetype || "unknown", pill: "low"};
  const card = apEl("article", p.autonomous ? "apCard apAutonomous" : "apCard");

  const head = apEl("div", "apCardHead");
  const titleWrap = apEl("div", "apCardTitle");
  const pickBtn = apEl("button", "eventlink", p.campaign_id);
  pickBtn.type = "button";
  pickBtn.dataset.appick = p.campaign_id;
  titleWrap.append(pickBtn, apEl("span", "pill " + archInfo.pill, archInfo.label));
  if (p.autonomous) {
   titleWrap.append(apEl("span", "pill critical", "AUTONOMOUS"));
  }
  const tierEl = apEl("span", "pill " + (tierPill[p.recommended_tier] || "low"), (p.recommended_tier || "L1") + " · " + (AP_FRICTION_LABELS[p.recommended_friction] || p.recommended_friction || "L0"));
  head.append(titleWrap, tierEl);
  card.append(head);

  const scoreRow = apEl("div", "apScoreRow");
  const autoBlock = apEl("div", "apMeterBlock");
  const autoLabel = apEl("div", "apMeterLabel");
  autoLabel.append(apEl("span", "", "自主度评分 (Autonomy)"), apEl("b", "", num(p.autonomy_score) + " / 100"));
  const autoTrack = apEl("div", "apMeterTrack");
  autoTrack.append(apEl("span", apFillClass(p.autonomy_score) + " " + apWidthClass(p.autonomy_score)));
  autoBlock.append(autoLabel, autoTrack);

  const threatBlock = apEl("div", "apMeterBlock");
  const threatLabel = apEl("div", "apMeterLabel");
  threatLabel.append(apEl("span", "", "威胁评分 (Threat)"), apEl("b", "", num(p.threat_score) + " / 100"));
  const threatTrack = apEl("div", "apMeterTrack");
  threatTrack.append(apEl("span", apFillClass(p.threat_score) + " " + apWidthClass(p.threat_score)));
  threatBlock.append(threatLabel, threatTrack);

  scoreRow.append(autoBlock, threatBlock);
  card.append(scoreRow);

  const metaLine = apEl("div", "apMetaLine");
  const stageText = AP_STAGE_LABELS[p.stage] || p.stage || "reconnaissance";
  const cadText = (p.cadence_ms > 0) ? ("节律 " + num(Math.round(p.cadence_ms)) + " ms (CV " + Number(p.cadence_cv || 0).toFixed(2) + ")") : "节律样本不足";
  metaLine.append(
   apEl("span", "", "阶段: " + stageText),
   apEl("span", "", "Workers " + num(p.worker_count) + " · 关联 " + num(p.correlations) + " · d" + num(p.depth)),
   apEl("span", "", cadText)
  );
  card.append(metaLine);

  const tagWrap = apEl("div", "apTags");
  for (const proto of (p.protocols || []).slice(0, 5)) {
   tagWrap.append(apEl("span", "pill tlPillProto", AG_PROTO_LABELS[proto] || proto));
  }
  for (const tag of (p.evidence_tags || []).slice(0, 6)) {
   tagWrap.append(apEl("span", "apTag", tag));
  }
  if (tagWrap.childNodes.length > 0) card.append(tagWrap);

  frag.append(card);
 }
 list.replaceChildren(frag);
}

async function fetchAgentProfiles(manual) {
 if (offline || mode !== "live" || !key) return false;
 if (apCtrl && !manual) return false;
 if (apCtrl) { apCtrl.abort(); apCtrl = null; }
 const ctrl = new AbortController();
 const timeout = setTimeout(() => ctrl.abort(), 6000);
 apCtrl = ctrl;
 const isCurrent = () => apCtrl === ctrl && mode === "live" && !!key;

 setAgentProfilerStatus("");
 try {
  const headers = {Authorization: "Bearer " + key};
  if (apETag && apData) headers["If-None-Match"] = apETag;
  const response = await fetch("/control/agent-profiles", {
   headers,
   cache: "no-store",
   credentials: "omit",
   redirect: "error",
   signal: ctrl.signal
  });
  if (!isCurrent()) return false;
  if (response.status === 401) { unauthorized(); return false; }
  if (response.status === 429) {
   setAgentProfilerStatus("智能体画像接口触发速率限制 (429)，请 1 秒后重试。");
   return false;
  }
  const respETag = response.headers.get("ETag") || "";
  apLastChecked = stamp(response.headers.get("Date") || new Date());
  if (response.status === 304 && apETag && respETag === apETag && apData) {
   apLastSnapETag = etag;
   renderAgentProfilerReport(apData, "实时画像 /control/agent-profiles", true);
   return true;
  }
  if (!response.ok) throw new Error("agent profiles unavailable");
  const payload = await response.json();
  if (!isCurrent()) return false;
  if (!payload || payload.schema_version !== AP_SCHEMA_VERSION) throw new Error("invalid agent profiles schema");
  const hdrAuto = response.headers.get("X-Ouroboros-Autonomous-Agents");
  if (hdrAuto !== null && payload.summary && Number.isFinite(Number(hdrAuto))) {
   payload.summary.autonomous_agents = Number(hdrAuto);
  }
  apETag = respETag;
  apData = payload;
  apLastSnapETag = etag;
  renderAgentProfilerReport(apData, "实时画像 /control/agent-profiles", false);
  return true;
 } catch {
  if (isCurrent()) {
   setAgentProfilerStatus("无法拉取 /control/agent-profiles，已保留上次画像结果。");
  }
  return false;
 } finally {
  clearTimeout(timeout);
  if (apCtrl === ctrl) apCtrl = null;
 }
}

function renderAgentProfilerOverview() {
 if (!data) return;
 const liveReady = !offline && mode === "live" && !!key;
 if (!liveReady) {
  setAgentProfilerStatus("");
  apLastChecked = "";
  renderAgentProfilerReport(buildAgentProfilesFromSnapshotJS(data), "离线回放同构投影", false);
  return;
 }
 if (apData) {
  renderAgentProfilerReport(apData, "实时画像 /control/agent-profiles", false);
 } else {
  renderAgentProfilerReport(buildAgentProfilesFromSnapshotJS(data), "实时快照预投影", false);
 }
 if (apAutoFetchedKey !== key || (etag && apLastSnapETag !== etag)) {
  apAutoFetchedKey = key;
  fetchAgentProfiles(false);
 }
}

by("apRefresh").addEventListener("click", () => {
 if (!offline && mode === "live" && key) {
  fetchAgentProfiles(true);
 } else if (data) {
  renderAgentProfilerOverview();
 }
});
by("apList").addEventListener("click", e => {
 const btn = e.target.closest("[data-appick]");
 if (!btn) return;
 stop();
 selected = btn.dataset.appick || "";
 by("lookup").value = "";
 by("scope").value = "one";
 render();
});
// === END AGENT PROFILER MODULE ===

change(mode);
if (!offline) {
 setInterval(() => refresh(), 3000);
 document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
}
})();
