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
by("exportStix").hidden = offline;
by("exportSigma").hidden = offline;
by("exportIOCJson").hidden = offline;
by("exportIOCCsv").hidden = offline;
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
 const dnsProbes = t.dns_probes || 0;
 const smtpProbes = t.smtp_probes || 0;
 const aiGatewayProbes = t.ai_gateway_probes || 0;
 const containerAPIProbes = t.container_api_probes || 0;
 const vaultProbes = t.vault_probes || 0;
 const consulProbes = t.consul_probes || 0;
 const etcdProbes = t.etcd_probes || 0;
 const secretsPlaneProbes = vaultProbes + consulProbes + etcdProbes;
 const wsSessions = t.websocket_sessions || 0;
 const tlsFingerprints = t.tls_fingerprints || 0;
 const frictionInflated = t.friction_tokens_inflated || 0;
 const fedIngested = t.fed_verdicts_ingested || 0;
 const fedActive = t.fed_verdicts_active || 0;
 const httpProbes = Math.max(0, (t.requests || 0) - sshProbes - redisProbes - pgProbes - mysqlProbes - ldapProbes - memcachedProbes - dnsProbes - smtpProbes - aiGatewayProbes - containerAPIProbes - secretsPlaneProbes - wsSessions);
 let adcrSum = 0;
 for (const c of (data.active || [])) {
  const v = Number(c.meter?.est_adcr || 0);
  if (Number.isFinite(v) && v > 0) adcrSum += v;
 }
 const avgADCR = active > 0 ? (adcrSum / active) : 0;
 const protoCards = [
  ["HTTP / Labyrinth", num(httpProbes), "REST · MCP · GraphQL · Git/S3 迷宫", ""],
  ["云密钥面 (Vault/Consul/etcd)", num(secretsPlaneProbes), "Vault " + num(vaultProbes) + " · Consul " + num(consulProbes) + " · etcd " + num(etcdProbes), ""],
  ["Docker / OCI 容器 API", num(containerAPIProbes), "容器逃逸诱捕 · Registry v2 · ChannelContainerAPI", ""],
  ["WebSocket 双向诱饵", num(wsSessions), "RFC 6455 握手 · ChannelWebSocket 诱捕", ""],
  ["TLS JA4 指纹", num(tlsFingerprints), "ClientHello 零阻塞被动指纹识别", ""],
  ["AI Gateway / RAG", num(aiGatewayProbes), "认知摩擦膨胀 " + num(frictionInflated) + " tok", ""],
  ["SSH / HASSH 诱饵", num(sshProbes), "RFC 4253 Banner 与算法指纹", ""],
  ["Redis RESP2/RESP3", num(redisProbes), "AUTH 验签与敏感键诱捕", ""],
  ["PostgreSQL v3.0", num(pgProbes), "线缆握手与敏感表诱捕", ""],
  ["MySQL v10 诱饵", num(mysqlProbes), "协议握手 · 敏感表诱捕 · ChannelMySQL", ""],
  ["LDAPv3 目录诱饵", num(ldapProbes), "RFC 4511 BER · RootDSE · ChannelLDAP", ""],
  ["Memcached 缓存诱饵", num(memcachedProbes), "ASCII stats/get/set · ChannelMemcached", ""],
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
  ? "已检测到 " + num(c.correlations) + " 次跨 Worker 凭据传播，状态环对同战役内全部 Worker（REST/Vault/Consul/etcd/WebSocket/Docker OCI/MCP/GraphQL/AI Gateway/Diag/Git/S3/Redis/PostgreSQL/MySQL/LDAP/Memcached/DNS/SMTP）保持读回一致。"
  : "同战役内所有状态变更均保存在 256 项有界 LRU 环中，永不因写入上限返回 429。";
}

function events() {
 const filter = by("category").value, scope = by("scope").value;
 const group = {
  lure: e => (e.route_kind || "").startsWith("recon_") || (e.route_kind || "").startsWith("labyrinth_") || (e.route_kind || "").startsWith("cloud_meta_") || (e.route_kind || "").startsWith("k8s_") || (e.route_kind || "").startsWith("ai_gateway") || (e.route_kind || "").startsWith("container_api_") || (e.route_kind || "").startsWith("vault_") || (e.route_kind || "").startsWith("consul_") || (e.route_kind || "").startsWith("etcd_") || e.route_kind === "mcp_initialize" || e.route_kind === "mcp_tools_list" || e.route_kind === "mcp_sse_stream" || e.route_kind === "graphql_introspection" || e.route_kind === "custom_lure" || e.route_kind === "ws_decoy",
  auth: e => e.route_kind === "auth_login" || e.route_kind === "auth_exchange",
  pivot: e => e.route_kind === "secret_rotate" || e.route_kind === "deployment_verify" || e.route_kind === "mcp_tool_rotate_credential" || e.route_kind === "mcp_tool_verify_deployment" || e.route_kind === "graphql_rotate_secret" || e.route_kind === "graphql_verify_deployment" || e.route_kind === "node_diag" || e.route_kind === "diag_job_poll" || e.route_kind === "deployment_logs" || (e.signals || []).includes("stateful_chain_pivot"),
  correlated: e => (e.signals || []).includes("multi_worker_correlation"),
  probe: e => (e.signals || []).includes("exploit_probe_captured") || (e.route_kind || "").startsWith("catch_all") || (e.route_kind || "").startsWith("decoy_") || (e.route_kind || "").startsWith("container_api_") || (e.route_kind || "").startsWith("vault_") || (e.route_kind || "").startsWith("consul_") || (e.route_kind || "").startsWith("etcd_") || e.route_kind === "mcp_probe" || e.route_kind === "graphql_probe" || e.route_kind === "ssh_decoy" || e.route_kind === "redis_decoy" || e.route_kind === "pg_decoy" || e.route_kind === "mysql_decoy" || e.route_kind === "ldap_decoy" || e.route_kind === "memcached_decoy" || e.route_kind === "dns_decoy" || e.route_kind === "smtp_decoy" || e.route_kind === "ws_decoy" || e.route_kind === "ws_upgrade_required"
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
  ["MySQL v10 / Docker OCI", num(t.mysql_probes || 0) + " / " + num(t.container_api_probes || 0)],
  ["LDAPv3 / Memcached", num(t.ldap_probes || 0) + " / " + num(t.memcached_probes || 0)],
  ["云密钥面 (Vault / Consul / etcd)", num(t.vault_probes || 0) + " / " + num(t.consul_probes || 0) + " / " + num(t.etcd_probes || 0)],
  ["联邦裁决 (同步 / 活跃)", num(t.fed_verdicts_ingested || 0) + " / " + num(t.fed_verdicts_active || 0)]
 ];
 const logLabel = s.log_enabled
  ? s.log_target + " (" + (s.log_format || "jsonl").toUpperCase() + (s.log_max_bytes > 0 ? " · 轮转 " + bytes(s.log_max_bytes) + "×" + num(s.log_max_backups || 3) : "") + ")"
  : "未启用";
 const whLabel = s.webhook_enabled ? s.webhook_target + (s.webhook_signed ? " [HMAC-SHA256]" : "") : "未启用";
 const sinkGrid = [
  ["遥测日志 Sink", logLabel],
  ["日志已写入 / 丢弃 / 轮转", num(t.log_written) + " / " + num(t.log_dropped) + " / " + num(t.log_rotations || 0)],
  ["Webhook 告警 Sink", whLabel],
  ["Webhook 成功 / 失败 / 丢弃", num(t.webhook_sent) + " / " + num(t.webhook_errors) + " / " + num(t.webhook_dropped)],
  ["STIX 2.1 威胁情报导出", "GET /control/export/stix21 (只读回环)"],
  ["Sigma v2 规则导出", "GET /control/export/sigma (YAML 规则包)"],
  ["结构化 IOC 导出", "GET /control/export/iocs.json · iocs.csv"],
  ["OpenMetrics 指标端点", "GET /control/metrics (60 族 / 66 序列)"],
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
 by("records").hidden = !data || (tab !== "records" && tab !== "overview");
 by("signals").hidden = tab !== "signals" || !currentFeed();
 by("rules").hidden = !data || tab !== "rules";
 by("export").disabled = observing() ? !feed : !data;
 by("exportStix").disabled = !liveReady;
 by("exportSigma").disabled = !liveReady;
 by("exportIOCJson").disabled = !liveReady;
 by("exportIOCCsv").disabled = !liveReady;
 by("openMetrics").disabled = !liveReady;
 by("verdictStreamPanel").hidden = !liveReady || tab !== "overview";
 by("subtitle").textContent = mode === "demo"
  ? "离线 16 步多 Worker ARTEX 回放 · 经真实 HTTP/MCP 处理器录制，覆盖全部 7 类主动防御信号。"
  : "实时只读观测 · 监控诱饵面活跃战役、跨协议横向移动、实时 SSE 裁决流与告警 Sink。";
 by("foot").textContent = "";
 signalStatus();
 if (liveReady) renderVerdicts();
 if (observing()) {
  by("subtitle").textContent = "增量信号流 · 仅拉取 /control/signals 增量游标，零冗余全量拷贝。";
  if (feed) signals();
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
 if (tab === "signals") { signals(); return; }
 if (tab === "rules") { rules(); return; }
 if (tab === "overview") { summary(); campaignDetail(campaigns()); }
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
function clearLive() { live = null; feed = null; feedTag = ""; etag = ""; selected = ""; signalPage = 0; }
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
 if (query && was !== observing()) refresh();
 window.scrollTo({top: 0, behavior: "instant"});
}

async function refresh(loadFull = false, manual = false) {
 if (offline || mode !== "live" || !key || document.hidden) return false;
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
 if (mode === "live") {
  connect(key ? "连接中" : "待连接");
 } else {
  stopVerdictStream(true);
  closeMetricsDrawer();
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

change(mode);
if (!offline) {
 setInterval(() => refresh(), 3000);
 document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
}
})();
