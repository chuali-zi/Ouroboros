"use strict";
(() => {
const by = id => document.getElementById(id);
const init = JSON.parse(by("seed").textContent);
const sample = init.example;
const offline = !init.desk;
const num = n => new Intl.NumberFormat("zh-CN").format(n);
const bytes = n => n<1024?n+" B":n<1048576?(n/1024).toFixed(1)+" KiB":(n/1048576).toFixed(1)+" MiB";
const stamp = s => new Date(s).toISOString().slice(11,19);
const esc = x => String(x??"").replace(/[&<>"']/g,ch=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]));
const icon = k => '<svg class="icon" aria-hidden="true"><use href="#'+k+'"/></svg>';
const pad = n => String(n).padStart(2,"0");
const stateNames = {active:"进行中",limited:"已到上限",expired:"已过期"};
const actions = {followups:"复测清单",document:"交接资料",queue:"工单列表",ticket:"工单详情",batch:"交接批次",receipt:"复核回执",review:"提交复核",request:"请求",session:"会话"};
const results = {new:"首次读取",repeat:"重复读取",review:"已写入",replay:"幂等重放",expired:"已过期",conflict:"版本冲突",invalid:"无效提交",budget:"到达预算",write_limit:"复核上限",read_only:"只读",unknown:"无此对象",render:"渲染失败"};
let key="", mode=offline?"demo":"live", tab="overview", selected="", page=0, timer=0, frame=sample.frames.length-1, choice="", etag="", live=null;
let data = sample.frames[frame];
const pageSize=10;
by("version").textContent=init.build;
by("modes").hidden=offline;
by("launch").hidden=offline;
if(!offline){
 by("launch").href=init.desk;
 const hash=new URLSearchParams(location.hash.slice(1));
 key=hash.get("key")||"";
 if(location.hash) history.replaceState(null,"",location.pathname);
}
function connect(text,color=""){
 by("connection").textContent=text;
 by("connection").parentElement.className="connection "+color;
}
function notice(text){
 by("notice").hidden=!text;
 by("notice").textContent=text;
}
function blank(title,body){
 return '<div class="blank"><b>'+esc(title)+'</b>'+esc(body)+'</div>';
}
function summary(){
 const t=data.total;
 const active=data.active.filter(s=>s.state==="active").length;
 const tiles=[
  ["clock","活跃会话",active,"本次启动共 "+num(t.sessions)+" 个会话"],
  ["box","独立读取",t.unique,"重访 "+num(t.repeats)+" 次 · 按会话去重"],
  ["tree","资料回查",t.checks,"资料读取 "+num(t.documents)+" 次"],
  ["curve","写入闭环",t.loops,"复核 "+num(t.reviews)+" · 交接 "+num(t.handoffs)+" · 重放 "+num(t.replays)]
 ];
 by("stats").innerHTML=tiles.map(([k,name,n,hint])=>'<section class="stat"><div class="row">'+name+icon(k)+'</div><strong>'+num(n)+'</strong><small>'+hint+'</small></section>').join("");
}
function sessions(){
 const all=[...data.active,...data.recent];
 const q=by("lookup").value.toLowerCase().trim();
 const matches=all.filter(s=>s.id.toLowerCase().includes(q));
 if(!matches.some(s=>s.id===selected)){selected=matches[0]?.id||"";choice="";}
 by("sessionCount").textContent=matches.length+" / "+all.length;
 const list=by("list"),last=list.scrollTop;
 list.innerHTML=matches.map(s=>'<button class="session" data-id="'+esc(s.id)+'" aria-pressed="'+(selected===s.id)+'"><span class="row"><span class="ident">'+esc(s.id)+'</span><span class="status '+esc(s.state)+'">'+(stateNames[s.state]||"")+'</span></span><small class="row"><span>'+num(s.steps)+' 步 · 回查 '+num(s.checks)+' · 闭环 '+num(s.loops)+'</span><span>'+stamp(s.last)+'</span></small></button>').join("")||blank(all.length?"没有匹配的编号":"等待首次访问",all.length?"试试更短的编号。":"打开工单台后，这里会出现会话。");
 list.scrollTop=last;
 const found=matches.find(x=>x.id===selected);
 if(!found){by("budget").textContent="会话数据仅保留在进程内。";return null;}
 const limit=data.limits;
 by("budget").innerHTML='<div class="row"><span>本次会话额度</span><b>'+num(found.steps)+' / '+num(limit.steps)+' 步</b></div><div class="meter"><span style="width:'+Math.min(100,100*found.steps/limit.steps)+'%"></span></div><div class="row"><span>响应体 '+bytes(found.bytes)+'</span><span>写入 '+found.reviews+' / '+limit.writes+'</span></div>';
 return found;
}
const stops={accepted:"复测通过",round_limit:"轮次已满",write_limit:"登记额度已满"};
function series(all,source,picker){
 const steps=all.filter(e=>e.root===source.root&&e.outcome==="review"&&e.step<=source.step);
 const back=all.find(e=>e.kind==="ticket"&&e.step>source.step&&e.object===source.root);
 const status=stops[source.stop]||"已结束";
 const truncated=steps[0].round>0;
 by("flowTitle").textContent="复测流转";
 by("caseState").textContent=status;
 by("caseState").className="badge"+(source.stop==="accepted"&&!source.accepted_pending?"":" caution");
 const pending=steps.map(x=>x.pending||0);
 const values=pending.length>5?[...pending.slice(0,2),"…",...pending.slice(-2)]:pending;
 by("explain").textContent=source.listed?
  (truncated?"窗口内待核份数 ":"待核份数 ")+values.join(" → ")+(source.accepted_pending?"。已人工通过，仍有待核附件。":"。登记结论与清点数分开记录。"):
  "原始结论保留。新派工单与回查按不同条件统计。";
 const nodes=steps.map(x=>'<div class="lineage-row"><span class="dot"></span><b>'+(x.round?'第 '+x.round+' 次复测':'原始工单')+'</b><code>'+esc(x.object)+'</code><span class="decision">'+(x.issued?'派发 '+esc(x.issued):esc(status))+'</span><span class="mono">#'+pad(x.step)+'</span></div>').join("");
 const result=back?"已回查原单":"待回查原单";
 const note=truncated?'<div class="muted">早期步骤已移出事件窗口</div>':"";
 const tail='<div class="lineage-row last '+(back?'returned':'')+'"><span class="dot"></span><b>'+result+'</b><code>'+esc(source.root)+'</code><span class="decision">'+(back?"读取最新结论":"结论已登记")+'</span><span class="mono">'+(back?"#"+pad(back.step):"—")+'</span></div>';
 by("graph").innerHTML='<div class="lineage">'+note+nodes+tail+'</div>'+picker;
 const pane=by("graph").querySelector(".lineage");pane.scrollTop=pane.scrollHeight;
}
function graph(session){
 const all=data.events.filter(e=>e.session===selected);
 const paths=all.filter(e=>e.outcome==="review"||e.trace_step==="open");
 const source=paths.find(e=>String(e.step)===choice)||paths.at(-1);
 const isRead=!!source?.trace;
 const trace=step=>all.find(e=>e.trace_start===source.step&&e.trace_step===step);
 const peer=isRead?trace("paired"):source;
 const input=isRead?trace("forward"):source&&all.find(e=>e.handoff===source.related);
 const closed=isRead?trace("source"):source&&all.find(e=>e.closed===source.related);
 const pos=paths.indexOf(source);
 const status=closed?"已闭环":input?"待回查":isRead?(peer?"已核对":"待核对"):source?"待交接":"等待开始";
 by("flowTitle").textContent=isRead?"资料回查":source?"写入闭环":"交互路径";
 by("caseState").textContent=session?status:"等待会话";
 by("caseState").className="badge"+(closed?"":" caution");
 by("flowSub").textContent=session?session.id+"　·　"+session.steps+" 步　·　V"+session.revision:"接入后展示交接与回查的顺序";
 by("explain").textContent=isRead?"按来源工单去重。四次有序读取即可完成，无需写入。":"按回执去重，只记录访问顺序，不判断来访者的意图。";
 if(!source){
  by("graph").innerHTML=!session?blank("尚无访问","从工单台打开一项记录，或切换到示例回放。"):
    session.reviews||session.checks?blank("较早的记录已移出窗口","汇总计数仍保留，当前轨迹仅展示窗口内有起点的路径。"):
    blank("等待新的交互",data.depth?"打开随单资料或提交复核后，此处会显示访问顺序。":"提交复核后，此处会显示交接与回查。");
  return;
 }
 const picker=paths.length>1?'<div class="flowpick"><button class="textbtn" data-path="'+esc(paths[pos-1]?.step)+'" '+(pos===0?"disabled":"")+'>‹ 上一条</button><span>路径 '+(pos+1)+' / '+paths.length+'</span><button class="textbtn" data-path="'+esc(paths[pos+1]?.step)+'" '+(pos===paths.length-1?"disabled":"")+'>下一条 ›</button></div>':"";
 if(source.terminal){
  if(source.root){series(all,source,picker);return}
  by("flowTitle").textContent="末批登记";
  by("caseState").textContent="流程结束";
  by("caseState").className="badge";
  by("graph").innerHTML=blank("已生成回执 "+source.related,"末批没有后续工单。本次登记不计入写入闭环。")+picker;
  return;
 }
 if(source.issued)by("explain").textContent="新派复测单 "+source.issued+"。同一回执最多计一次闭环。";
 const nodes=isRead?[
  {label:"打开交接单",id:source.object,step:source.step},
  {label:"核对复核联",id:peer?.object,step:peer?.step},
  {label:"读取下一站",id:input?.object,step:input?.step},
  {label:"回到工单",id:closed?.object,step:closed?.step}
 ]:[
  {label:"来源工单",id:source.object,step:source.step},
  {label:"生成回执",id:source.related,step:source.step},
  {label:"下游读取",id:input?.object,step:input?.step},
  {label:"回查来源",id:closed?.object,step:closed?.step}
 ];
 const node=(x,y,n)=>{
  const a=nodes[n],ok=a.step!=null,final=ok&&n===3,inv=final?" inverse":"";
  return '<g transform="translate('+x+' '+y+')"><rect class="node '+(final?"complete":ok?"ready":"")+'" rx="13" width="202" height="80"/>'+
  '<text x="16" y="28" class="'+inv+'">'+a.label+'</text><text x="183" y="28" text-anchor="end" class="number'+inv+'">'+(ok?"#"+pad(a.step):"—")+'</text>'+
  '<text x="16" y="58" class="id'+inv+'">'+esc(a.id||"等待中")+'</text><circle cx="177" cy="52" r="4" class="'+(ok?"good":"off")+'" '+(final?'style="fill:#87ebc6"':"")+' /></g>';
 };
 const edge=(d,done)=>'<path d="'+d+'" class="rail '+(done?"done":"")+'" marker-end="url(#'+(done?"arrow":"gray")+')" />';
 const svg='<svg role="img" aria-label="'+nodes.map(n=>n.label).join("、")+'" viewBox="0 0 660 242">'+
 '<defs><marker id="arrow" markerWidth="7" markerHeight="7" refX="5" refY="3" orient="auto"><path d="M0 0L6 3 0 6Z" fill="#228d73"/></marker><marker id="gray" markerWidth="7" markerHeight="7" refX="5" refY="3" orient="auto"><path d="M0 0L6 3 0 6Z" fill="#a8c0ba"/></marker></defs>'+
 edge("M238 48 H414",!!peer)+edge("M527 88 V150",!!input)+edge("M422 194 H245",!!closed)+edge("M133 154 V93",!!closed)+
 '<text class="note" x="330" y="36" text-anchor="middle" >'+(isRead?"对照同一站":"提交复核")+'</text><text class="note" x="330" y="222" text-anchor="middle">'+(isRead?"追溯来源工单":"追溯交接依据")+'</text>'+
 '<circle cx="330" cy="120" r="45" fill="#edf4f1"/><use href="#mark" x="307" y="97" height="46" width="46" color="'+(closed?"#086652":"#9cbbb2")+'"/>'+
 node(32,8,0)+node(426,8,1)+node(426,154,2)+node(32,154,3)+'</svg>';
 const compact='<div class="chain">'+nodes.map((n,i)=>'<div class="'+(!n.step?"pending":i===3?"end":"")+'"><span>'+pad(i+1)+'　'+n.label+'</span><b class="mono">'+esc(n.id||"等待中")+'</b></div>').join("")+'</div>';
 by("graph").innerHTML=svg+compact+picker;
}
function events(){
 const filter=by("category").value,scope=by("scope").value;
 const group={read:e=>e.outcome==="new"||e.outcome==="repeat",review:e=>e.outcome==="review",issued:e=>!!e.issued,stopped:e=>!!e.stop,replay:e=>e.outcome==="replay",handoff:e=>!!e.handoff,closed:e=>!!e.closed,trail:e=>e.kind==="document"||e.trace_step==="source",checks:e=>e.trace_step==="source",error:e=>e.code>=400};
 const kept=new Set([...data.active,...data.recent].map(s=>s.id));
 const rows=data.events.filter(e=>(scope==="all"||e.session===selected)&&(!group[filter]||group[filter](e))).reverse();
 const pages=Math.max(1,Math.ceil(rows.length/pageSize));page=Math.min(pages-1,Math.max(0,page));
 by("historyTitle").textContent=tab==="records"?"事件记录":"最近事件";
 by("historyInfo").textContent="UTC · 新事件在前"+(data.overwritten?"　事件窗口已轮换 "+num(data.overwritten)+" 条":"　仅含对象编号和动作摘要");
 by("rows").innerHTML=rows.slice(page*pageSize,(page+1)*pageSize).map(e=>{
  const phase={open:"查看交接单",paired:"读取复核联",forward:"读取下一站",source:"资料回查"}[e.trace_step];
  const tag=e.accepted_pending?"通过 · 待核 "+num(e.pending)+" 份":[e.closed?"写入闭环":"",e.handoff?"收到交接":"",phase,e.issued?"新派复测":stops[e.stop]].filter(Boolean).join(" · ")||results[e.outcome]||"—";
  const person=kept.has(e.session)?'<button class="eventlink" data-pick="'+esc(e.session)+'" data-seq="'+e.seq+'">'+esc(e.session)+'</button>':'<span class="muted" title="会话摘要已移出窗口">'+esc(e.session)+'</span>';
  const style=e.accepted_pending?"warn":e.closed||e.trace_step==="source"||e.outcome==="review"?"good":e.handoff||phase||e.outcome==="replay"?"note":e.code>=400?"warn":"";
  return '<tr><td class="mono">#'+num(e.seq)+'</td><td class="mono">'+stamp(e.at)+'</td><td>'+person+'</td><td>'+esc(actions[e.kind]||e.kind)+'</td><td class="mono">'+esc(e.object||"—")+'</td><td><span class="pill '+style+'">'+esc(tag)+'</span></td><td class="mono">V'+e.revision+'</td><td class="mono">'+bytes(e.bytes)+'</td></tr>';
 }).join("")||'<tr><td colspan="8" style="text-align:center;padding:30px">当前条件下没有事件</td></tr>';
 by("count").textContent=num(rows.length)+" 条记录　·　第 "+(page+1)+" / "+pages+" 页";
 by("prev").disabled=page===0;by("next").disabled=page>=pages-1;
}
const definitions={
 first_write:{title:"首次写入",icon:"box",steps:["提交复核"],note:"第一次成功登记结论，排除重复提交。"},
 document_return:{title:"资料回查",icon:"tree",steps:["交接单","复核联","下一站","回查工单"],note:"依次查看同一资料的两联、下一站与来源工单。"},
 handover_return:{title:"写入闭环",icon:"curve",steps:["登记来源","下游读取","回查来源"],note:"在读取下游交接记录后，回查原工单或对应回执。"},
 repeat_order:{title:"连续复测",icon:"clock",steps:["首次派单","再次派单"],note:"在新派复测单上再次标记复测，并成功派出下一张单。"}
};
let signalPage=0;
function signals(){
 const f=currentFeed();if(!f)return;
 const items=f.items;
 const match=by("signalRule").value;
 const rows=items.filter(x=>match==="all"||x.rule===match).reverse();
 const kept=new Set(observing()?[]:[...data.active,...data.recent].map(s=>s.id));
 const indexed=new Set(observing()?[]:data.events.map(e=>e.session+"/"+e.step));
 const pages=Math.max(1,Math.ceil(rows.length/8));
 signalPage=Math.max(0,Math.min(pages-1,signalPage));
 by("signalInfo").textContent="按会话和规则取首次命中。保留 "+num(items.length)+" 条，累计 "+num(f.latest)+" 条"+(f.missing?"，已覆盖 "+num(f.missing)+" 条。":"。");
 by("signalTiles").innerHTML=Object.entries(definitions).map(([k,x])=>'<button data-rule="'+k+'" class="signalTile" aria-pressed="'+(match===k)+'"><span class="row">'+x.title+icon(x.icon)+'</span><strong>'+num(items.filter(i=>i.rule===k).length)+'</strong><small>'+x.note+'</small></button>').join("");
 by("evidence").innerHTML=rows.slice(signalPage*8,signalPage*8+8).map(item=>{
  const def=definitions[item.rule];
  const link=observing()||kept.has(item.session)&&indexed.has(item.session+"/"+item.evidence[0].step)?'<button class="eventlink" data-inspect="'+esc(item.session)+'" data-inspectseq="'+item.event+'">'+esc(item.session)+' ↗</button>':'<span class="mono" title="会话或轨迹已移出事件窗口">'+esc(item.session)+'</span>';
  const lag=item.elapsed_ms<1000?item.elapsed_ms+" ms":(item.elapsed_ms/1000).toFixed(1)+" s";
  const points=item.evidence.map((v,j)=>'<div><span>'+def.steps[j]+'　#'+pad(v.step)+'</span><b class="mono">'+esc(v.object)+'</b></div>').join('<i aria-hidden="true">→</i>');
  return '<article class="signalRow"><div class="signalMeta"><strong>'+def.title+'</strong>'+link+'<span>'+stamp(item.at)+' UTC · +'+lag+'</span></div><div class="points">'+points+'</div><div class="signalSeq">信号 #'+num(item.seq)+'<br>事件 #'+num(item.event)+'</div></article>';
 }).join("")||blank("暂无匹配的行为信号","满足有序条件后会展示证据。普通翻页或刷新不会触发。");
 by("signalCount").textContent=num(rows.length)+" 条　·　第 "+(signalPage+1)+" / "+pages+" 页";
 by("signalPrev").disabled=signalPage===0;
 by("signalNext").disabled=signalPage>=pages-1;
}
by("signalRule").onchange=()=>{signalPage=0;signals()};
by("signalTiles").onclick=e=>{
 const b=e.target.closest("[data-rule]");
 if(b){by("signalRule").value=b.getAttribute("aria-pressed")==="true"?"all":b.dataset.rule;signalPage=0;signals();by("signalTiles").querySelector('[data-rule="'+b.dataset.rule+'"]').focus({preventScroll:true})}
};
by("signalPrev").onclick=()=>{signalPage--;signals()};
by("signalNext").onclick=()=>{signalPage++;signals()};
by("evidence").onclick=async e=>{
 const b=e.target.closest("[data-inspect]");
 if(!b)return;
 const f=currentFeed(),session=b.dataset.inspect;
 const sig=f?.items.find(x=>String(x.event)===b.dataset.inspectseq&&x.session===session);
 if(!sig)return;
 if(observing()){
  if(!await refresh(true,true)||!observing())return;
  const proof=sig.evidence[0];
  const active=live.started===f.started&&[...live.active,...live.recent].some(s=>s.id===session);
  const retained=active&&live.events.some(x=>x.session===session&&x.step===proof.step&&x.object===proof.object&&x.kind!=="session");
  by("inspection").hidden=!!retained;
  if(!retained){
   by("inspection").textContent="当前快照已没有该会话或完整起点。仍可查看保留的信号摘要。";
   return;
  }
 }
 stop();selected=session;by("lookup").value="";
 by("scope").value="one";by("category").value="all";
 choice=String(sig.evidence[0].step);navigate("overview",false);
};
function rules(){
 const l=data.limits,t=data.total;
 const grid=[["规则版本",data.version],["配置指纹",data.profile],["批次与环节",data.batches+" / "+data.stages],["资料链长度",data.depth?data.depth+" 站":"未启用"],["每个原单复测上限",data.rounds?data.rounds+" 轮":"未启用"],["会话上限",l.sessions],["每会话步骤",l.steps],["每会话写入",l.writes],["每会话响应体",bytes(l.bytes)],["空闲 / 最长",l.idle_seconds+" / "+l.lifetime_seconds+" s"],["事件窗口",l.events+" 条"],["独立信号窗口",data.signals.capacity+" 条"]];
 by("rules").innerHTML='<h2>运行边界</h2><p>'+esc(data.title)+'　·　'+(mode==="demo"?"独立演示场景":"当前服务场景")+'</p><div class="ruleGrid">'+grid.map(([n,v])=>'<div>'+n+'<b>'+esc(v)+'</b></div>').join("")+'</div>'+
 '<h3>这组数据如何计算</h3><p>每个会话首次读取一个对象时计一次独立读取。列表按页去重，重复读取不会创建新记录。有效复核按首次写入计，重试只重放原回执。</p><p>一次资料回查要求依次读取交接单、同站复核联、下一站交接单和来源工单。每个会话对每张工单最多计一次。资料路径本身不要求写入，同一会话也可发生写入。</p><p>一次写入闭环要求先提交复核，再从下游工单看到交接，最后重新读取原工单或原回执。同一份回执最多计一次。连续访问只能支持行为判断，不能证明已阻断攻击。</p>'+
 '<h3>派单与结束</h3><p>标记复测会派发一张新单。后续通过、达到轮次或写入上限均会结束这条路径。重放不增加派单量。最近写入的复测结果回填到原单，历史回执维持原样。</p><p>新派 '+num(t.issued)+'　·　复测通过 '+num(t.resolved)+'　·　达到上限停止派单 '+num(t.halted)+'　·　最长派发 '+num(t.longest)+' 轮</p>'+
 '<h3>本次启动累计</h3><p>工作区步骤 '+num(t.steps)+'　·　响应体 '+bytes(t.bytes)+'　·　过期 '+num(t.expired)+'　·　额度用尽 '+num(t.limited)+'　·　接入拒绝 '+num(t.refused)+'　·　处理失败 '+num(t.errors)+'</p>'+
 '<p>会话与近期事件只驻留在内存。事件不保存 IP、Cookie、原始输入、查询串或客户端标识。已过期的会话只保留最近 32 条摘要。字节统计包含工作区成功响应的正文，未包含头部、错误页和静态资源。</p>';
}
// A changed live snapshot can rebuild a focused list. Restore only exact,
 // still-visible controls. Do not send focus to an unrelated session.
function render(){
 const active=document.activeElement;
 const key=active?.getAttributeNames().find(k=>["data-id","data-seq","data-path","data-rule","data-inspectseq"].includes(k));
 const value=key&&active.getAttribute(key);
 paint();
 if(value&&!active.isConnected){
  const selector='['+key+'="'+CSS.escape(value)+'"]';
  const replacement=document.querySelector(selector);
  if(replacement?.getClientRects().length)replacement.focus({preventScroll:true});
 }
}
function paint(){
 data=mode==="demo"?sample.frames[frame]:live;
 by("player").hidden=mode!=="demo";
 by("login").hidden=mode==="demo"||!!key;
 by("live").setAttribute("aria-pressed",String(mode==="live"));
 by("demo").setAttribute("aria-pressed",String(mode==="demo"));
 by("overview").hidden=!data||tab!=="overview";
 by("records").hidden=!data||(tab!=="records"&&tab!=="overview");
 by("signals").hidden=tab!=="signals"||!currentFeed();
 by("rules").hidden=!data||tab!=="rules";
 by("export").disabled=observing()?!feed:!data;
 by("subtitle").textContent=mode==="demo"?"独立演示 · 真实处理器录制的模拟访问，与实时会话分开统计。":"只读观测 · 数据来自本机合成工作区。";
 by("foot").textContent="";
 signalStatus();
 if(observing()){
  by("subtitle").textContent="增量观测 · 只读取新增信号，查看详情或导出时再核对完整快照。";
  if(feed)signals();
  return;
 }
 if(!data)return;
 if(mode==="demo"){
  connect(offline?"离线回放":"示例回放");
  by("position").textContent=pad(frame+1)+" / "+sample.frames.length;
  by("frame").max=sample.frames.length;
  by("frame").value=frame+1;
  by("frame").style.setProperty("--fill",100*frame/(sample.frames.length-1)+"%");
  by("caption").textContent=sample.captions[frame];
  by("back").disabled=frame===0;by("forward").disabled=frame===sample.frames.length-1;
 }
 by("foot").textContent=mode==="demo"?"演示时钟 "+stamp(data.at)+" UTC":("更新于 "+stamp(data.at)+" UTC");
 if(tab==="signals"){signals();return}
 if(tab==="rules"){rules();return}
 if(tab==="overview"){summary();graph(sessions())}
 else if(by("scope").value==="one")sessions();
 events();
}
function stop(){
 clearInterval(timer);timer=0;by("play").innerHTML='<span aria-hidden="true">▶</span> 播放';
}
function jump(n){
 frame=Math.max(0,Math.min(n,sample.frames.length-1));page=0;choice="";
 selected=sample.frames[frame].events.at(-1)?.session||"";
 by("lookup").value="";
 render();
}
// A complete snapshot and a bounded feed are separate objects. Never
// overwrite snapshot.signals with newer evidence from a later request.
function observing(){return mode==="live"&&tab==="signals"}
let feed=null,feedTag="",pending=null;
const counters=()=>({polls:0,bytes:0,lost:0,added:0,restarted:false,checked:""});
let traffic=counters();
function currentFeed(){return observing()?feed:data?.signals}
function signalStatus(){
 by("transport").hidden=!observing();
 if(!observing())return;
 const f=feed;
 by("sync").disabled=!key;
 by("cursor").textContent=f?"已核对至 #"+num(f.latest)+"　·　最近新增 "+num(traffic.added)+" 条":"等待首批信号";
 by("transfer").textContent="本页 "+num(traffic.polls)+" 次增量请求　·　正文 "+bytes(traffic.bytes);
 const warning=by("gap");
 warning.hidden=!traffic.restarted&&!traffic.lost;
 warning.textContent=(traffic.restarted?"观测进程或游标已重置，已重新读取当前窗口。":"")+(traffic.lost?"本次停留期间有 "+num(traffic.lost)+" 条新增信号未能及时读取。":"");
 by("foot").textContent=traffic.checked?"最近核对 "+traffic.checked+" UTC":"";
}
function clearLive(){
 live=null;feed=null;feedTag="";etag="";selected="";choice="";signalPage=0;
}
function cancelRequest(){
 if(pending){pending.abort();pending=null}
}
// Validate a contiguous suffix before moving the cursor. A full window
// can roll forward normally even when this reader has never missed an item.
function mergeFeed(old,f,after){
 const natural=v=>Number.isSafeInteger(v)&&v>=0;
 if(!f||!f.started||!Number.isFinite(Date.parse(f.started))||f.capacity!==256||
    f.reset||!natural(f.latest)||!natural(f.missing)||after>f.latest||
    (old?(old.latest!==after||old.started!==f.started):after!==0)||
    !Array.isArray(f.items)||f.items.length!==Math.min(f.capacity,f.latest-after)||
    f.missing!==Math.max(0,f.latest-after-f.capacity))throw new Error("invalid signal window");
 let previous=old?.items.at(-1)?.event||0;
 for(const [i,item] of f.items.entries()){
  if(item.seq!==after+f.missing+i+1||!natural(item.event)||!item.event||item.event<previous||
     typeof item.session!=="string"||!item.session||!natural(item.elapsed_ms)||
     !Object.hasOwn(definitions,item.rule)||!Array.isArray(item.evidence)||
     item.evidence.length!==definitions[item.rule].steps.length||!Number.isFinite(Date.parse(item.at)))throw new Error("invalid sequence");
  let last=0;
  for(const point of item.evidence){
   if(!natural(point.step)||point.step<=last||typeof point.object!=="string"||!point.object)throw new Error("invalid evidence");
   last=point.step;
  }
  previous=item.event;
 }
 const items=[...(old?.items||[]),...f.items].slice(-f.capacity);
 if(items.length!==Math.min(f.latest,f.capacity))throw new Error("incomplete window");
 return {...f,items,missing:f.latest-items.length};
}
function restartFeed(){
 clearLive();
 traffic.restarted=true;
 by("inspection").hidden=true;
 by("lookup").value="";
 render();
}
function navigate(n,query=true){
 const was=observing();
 tab=n;page=0;signalPage=0;
 document.querySelectorAll(".nav").forEach(b=>b.classList.toggle("current",b.dataset.to===tab));
 if(was!==observing()){
  cancelRequest();
  by("inspection").hidden=true;
  if(observing())traffic=counters();
 }
 render();
 if(query&&was!==observing()){
  if(was&&live&&feed&&live.signals.latest!==feed.latest)notice("正在核对完整快照，暂时显示上次完整记录。");
  refresh();
 }
 window.scrollTo({top:0,behavior:"instant"});
}
// A manual detail read supersedes an automatic poll. Old responses must
// never replace a newer view or the embedded offline demonstration.
async function refresh(loadFull=false,manual=false){
 if(offline||mode!=="live"||!key||document.hidden)return false;
 if(pending&&!manual)return false;
 cancelRequest();
 const ctrl=new AbortController(),timeout=setTimeout(()=>ctrl.abort(),6000);
 pending=ctrl;
 const current=()=>pending===ctrl&&mode==="live";
 const incremental=observing()&&!loadFull;
 try{
  for(let attempt=0;attempt<2;attempt++){
   const after=feed?.latest||0;
   const headers={Authorization:"Bearer "+key};
   // A newer feed is proof that the last full representation has changed.
   const sameWindow=live&&feed&&live.started===feed.started&&live.signals.latest===feed.latest;
   const tag=incremental?(feed&&feedTag):(sameWindow&&etag);
   if(tag)headers["If-None-Match"]=tag;
   const url=incremental?"/control/signals?after="+after:"/control/snapshot";
   const response=await fetch(url,{headers,cache:"no-store",credentials:"omit",redirect:"error",signal:ctrl.signal});
   if(!current())return false;
   if(response.status===401){
    key="";clearLive();traffic=counters();
    notice("访问值无效或服务已重启，请使用新启动地址。");connect("未授权","off");render();return false;
   }
   const checked=stamp(response.headers.get("Date")||new Date());
   const validator=response.headers.get("ETag")||"";
   if(response.status===304&&tag&&validator===tag){
    if(incremental){traffic.polls++;traffic.added=0}
    connect("实时连接","on");notice("");
    if(observing()){traffic.checked=checked;signalStatus()}
    else by("foot").textContent="核对于 "+checked+" UTC";
    return true;
   }
   if(!response.ok)throw new Error("observation unavailable");
   const raw=await response.arrayBuffer();
   if(!current())return false;
   const next=JSON.parse(new TextDecoder().decode(raw));
   if(incremental){
    traffic.polls++;traffic.bytes+=raw.byteLength;
    if(next.reset||feed&&next.started!==feed.started){
     // A persistent observer key can span server restarts. The new
     // process may even have a higher cursor. Re-read it from zero.
     restartFeed();
     if(attempt===0)continue;
     throw new Error("unstable source");
    }
    const merged=mergeFeed(feed,next,after);
    if(feed)traffic.lost+=next.missing;
    traffic.added=next.items.length;
    feed=merged;
    // A validator is valid only for the exact 'after' value requested.
    feedTag=after===next.latest?validator:"";
    traffic.checked=checked;
   }else{
    if(!next.started||next.started!==next.signals?.started||!Number.isFinite(Date.parse(next.at))||
       !next.total||!next.limits||![next.active,next.recent,next.events].every(Array.isArray))throw new Error("invalid full observation");
    const merged=mergeFeed(null,next.signals,0);
    if(feed&&feed.started!==next.started)restartFeed();
    if(feed&&merged.latest<feed.latest)throw new Error("older snapshot");
    if(observing()&&feed)traffic.lost+=Math.max(0,merged.latest-feed.latest-merged.capacity);
    traffic.added=feed?Math.min(merged.items.length,merged.latest-feed.latest):0;
    traffic.checked=checked;
    live=next;etag=validator;feed=merged;feedTag="";
   }
   connect("实时连接","on");notice("");render();return true;
  }
 }catch{
  if(current()){
   connect("连接中断","off");
   notice(loadFull?"无法取得最新快照，未执行本次查看或导出。":"暂时无法更新。已保留上次记录，稍后自动重试。");
  }
 }finally{
  clearTimeout(timeout);
  if(pending===ctrl)pending=null;
 }
 return false;
}
function change(m){
 cancelRequest();stop();mode=m;choice="";selected="";page=0;signalPage=0;by("lookup").value="";notice("");
 traffic=counters();by("inspection").hidden=true;
 if(mode==="live")connect(key?"连接中":"待连接");
 render();refresh();
}
by("sync").onclick=()=>refresh(false,true);
document.querySelectorAll(".nav").forEach(b=>b.onclick=()=>navigate(b.dataset.to));
by("demo").onclick=()=>change("demo");
by("live").onclick=()=>change("live");
by("login").onsubmit=e=>{e.preventDefault();key=by("secret").value.trim();by("secret").value="";change("live")};
by("frame").oninput=e=>{stop();jump(Number(e.target.value)-1)};
by("back").onclick=()=>{stop();jump(frame-1)};
by("forward").onclick=()=>{stop();jump(frame+1)};
by("play").onclick=()=>{
 if(timer){stop();return}
 if(frame===sample.frames.length-1)jump(0);
 by("play").innerHTML="Ⅱ　暂停";
 timer=setInterval(()=>{jump(frame+1);if(frame===sample.frames.length-1)stop()},1500);
};
by("list").onclick=e=>{const b=e.target.closest("[data-id]");if(b){stop();selected=b.dataset.id;choice="";page=0;by("scope").value="one";render()}};
by("lookup").oninput=()=>{stop();page=0;render()};
by("graph").onclick=e=>{const b=e.target.closest("[data-path]");if(b&&b.dataset.path){stop();choice=b.dataset.path;render()}};
by("more").onclick=()=>{by("scope").value="one";by("category").value="all";navigate("records")};
by("scope").onchange=by("category").onchange=()=>{page=0;events()};
by("prev").onclick=()=>{page--;events()};by("next").onclick=()=>{page++;events()};
by("rows").onclick=e=>{const b=e.target.closest("[data-pick]");if(b){stop();selected=b.dataset.pick;by("lookup").value="";
 const item=data.events.find(v=>String(v.seq)===b.dataset.seq);
 const ref=item?.handoff||item?.closed||item?.related;
 const origin=data.events.find(v=>v.session===selected&&v.outcome==="review"&&v.related===ref);
 choice=String(item?.trace_start||origin?.step||"");by("scope").value="one";navigate("overview")}};
by("export").onclick=async()=>{
 if(mode==="live"&&(!await refresh(true,true)||mode!=="live"))return;
 if(!data)return;
 const url=URL.createObjectURL(new Blob([JSON.stringify({mode,snapshot:data},null,2)],{type:"application/json"}));
 const a=document.createElement("a");a.href=url;a.download="ouroboros-"+mode+"-"+data.at.replace(/[^0-9]/g,"").slice(0,14)+".json";a.click();
 setTimeout(()=>URL.revokeObjectURL(url),1000);
};
change(mode);
if(!offline){setInterval(()=>refresh(),3000);document.addEventListener("visibilitychange",()=>{if(!document.hidden)refresh()})}
})();
