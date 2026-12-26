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
const actions = {queue:"工单列表",ticket:"工单详情",batch:"交接批次",receipt:"复核回执",review:"提交复核",request:"请求",session:"会话"};
const results = {new:"首次读取",repeat:"重复读取",review:"已写入",replay:"幂等重放",expired:"已过期",conflict:"版本冲突",invalid:"无效提交",budget:"到达预算",write_limit:"复核上限",read_only:"只读",unknown:"无此对象",render:"渲染失败"};
let key="", mode=offline?"demo":"live", tab="overview", selected="", page=0, timer=0, frame=sample.frames.length-1, choice="", live=null, pending=false;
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
  ["tree","有效复核",t.reviews,"重复提交 "+num(t.replays)+" 次"],
  ["curve","已核验闭环",t.loops,"已读取交接 "+num(t.handoffs)+" 次"]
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
 list.innerHTML=matches.map(s=>'<button class="session" data-id="'+esc(s.id)+'" aria-pressed="'+(selected===s.id)+'"><span class="row"><span class="ident">'+esc(s.id)+'</span><span class="status '+esc(s.state)+'">'+(stateNames[s.state]||"")+'</span></span><small class="row"><span>'+num(s.steps)+' 步 · '+num(s.loops)+' 闭环</span><span>'+stamp(s.last)+'</span></small></button>').join("")||blank(all.length?"没有匹配的编号":"等待首次访问",all.length?"试试更短的编号。":"打开工单台后，这里会出现会话。");
 list.scrollTop=last;
 const found=matches.find(x=>x.id===selected);
 if(!found){by("budget").textContent="会话数据仅保留在进程内。";return null;}
 const limit=data.limits;
 by("budget").innerHTML='<div class="row"><span>本次会话额度</span><b>'+num(found.steps)+' / '+num(limit.steps)+' 步</b></div><div class="meter"><span style="width:'+Math.min(100,100*found.steps/limit.steps)+'%"></span></div><div class="row"><span>响应体 '+bytes(found.bytes)+'</span><span>写入 '+found.reviews+' / '+limit.writes+'</span></div>';
 return found;
}
function graph(session){
 const all=data.events.filter(e=>e.session===selected);
 const reviews=all.filter(e=>e.outcome==="review");
 const source=reviews.find(e=>e.related===choice)||reviews.at(-1);
 const input=source&&all.find(e=>e.handoff===source.related);
 const closed=source&&all.find(e=>e.closed===source.related);
 const pos=reviews.indexOf(source);
 const status=closed?"已闭环":input?"已交接":source?"待交接":"待复核";
 by("caseState").textContent=session?status:"等待会话";
 by("caseState").className="badge"+(closed?"":" caution");
 by("flowSub").textContent=session?session.id+"　·　"+session.steps+" 步　·　V"+session.revision:"接入后展示复核与回查的顺序";
 by("explain").textContent="闭环按回执去重，只说明访问顺序，不判断来访者的意图。";
 if(!source){
  by("graph").innerHTML=!session?blank("尚无访问","从工单台打开一项记录，或切换到示例回放。"):
    session.reviews?blank("较早的复核已移出窗口","汇总计数仍保留，轨迹只显示当前事件窗口内的完整记录。"):
    blank("尚无复核回执","仅阅读和翻页不会产生闭环。提交复核后，此处会显示交接与回查。");
  return;
 }
 const nodes=[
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
 const svg='<svg role="img" aria-label="来源工单、回执、下游读取与回查来源的有序关系" viewBox="0 0 660 242">'+
 '<defs><marker id="arrow" markerWidth="7" markerHeight="7" refX="5" refY="3" orient="auto"><path d="M0 0L6 3 0 6Z" fill="#228d73"/></marker><marker id="gray" markerWidth="7" markerHeight="7" refX="5" refY="3" orient="auto"><path d="M0 0L6 3 0 6Z" fill="#a8c0ba"/></marker></defs>'+
 edge("M238 48 H414",true)+edge("M527 88 V150",!!input)+edge("M422 194 H245",!!closed)+edge("M133 154 V93",!!closed)+
 '<text class="note" x="330" y="36" text-anchor="middle">提交复核</text><text class="note" x="330" y="222" text-anchor="middle">追溯交接依据</text>'+
 '<circle cx="330" cy="120" r="45" fill="#edf4f1"/><use href="#mark" x="307" y="97" height="46" width="46" color="'+(closed?"#086652":"#9cbbb2")+'"/>'+
 node(32,8,0)+node(426,8,1)+node(426,154,2)+node(32,154,3)+'</svg>';
 const compact='<div class="chain">'+nodes.map((n,i)=>'<div class="'+(!n.step?"pending":i===3?"end":"")+'"><span>'+pad(i+1)+'　'+n.label+'</span><b class="mono">'+esc(n.id||"等待中")+'</b></div>').join("")+'</div>';
 const picker=reviews.length>1?'<div class="flowpick"><button class="textbtn" data-receipt="'+esc(reviews[pos-1]?.related)+'" '+(pos===0?"disabled":"")+'>‹ 上一份</button><span>回执 '+(pos+1)+' / '+reviews.length+'</span><button class="textbtn" data-receipt="'+esc(reviews[pos+1]?.related)+'" '+(pos===reviews.length-1?"disabled":"")+'>下一份 ›</button></div>':"";
 by("graph").innerHTML=svg+compact+picker;
}
function events(){
 const filter=by("category").value,scope=by("scope").value;
 const group={read:e=>e.outcome==="new"||e.outcome==="repeat",review:e=>e.outcome==="review",replay:e=>e.outcome==="replay",handoff:e=>!!e.handoff,closed:e=>!!e.closed,error:e=>e.code>=400};
 const rows=data.events.filter(e=>(scope==="all"||e.session===selected)&&(!group[filter]||group[filter](e))).reverse();
 const pages=Math.max(1,Math.ceil(rows.length/pageSize));page=Math.min(pages-1,Math.max(0,page));
 by("historyTitle").textContent=tab==="records"?"事件记录":"最近事件";
 by("historyInfo").textContent="UTC · 新事件在前"+(data.overwritten?"　事件窗口已轮换 "+num(data.overwritten)+" 条":"　仅含对象编号和动作摘要");
 by("rows").innerHTML=rows.slice(page*pageSize,(page+1)*pageSize).map(e=>{
  const tag=e.closed?"回查闭环":e.handoff?"收到交接":results[e.outcome]||"—";
  const style=e.closed||e.outcome==="review"?"good":e.handoff||e.outcome==="replay"?"note":e.code>=400?"warn":"";
  return '<tr><td class="mono">#'+num(e.seq)+'</td><td class="mono">'+stamp(e.at)+'</td><td><button class="eventlink" data-pick="'+esc(e.session)+'">'+esc(e.session)+'</button></td><td>'+esc(actions[e.kind]||e.kind)+'</td><td class="mono">'+esc(e.object||"—")+'</td><td><span class="pill '+style+'">'+esc(tag)+'</span></td><td class="mono">V'+e.revision+'</td><td class="mono">'+bytes(e.bytes)+'</td></tr>';
 }).join("")||'<tr><td colspan="8" style="text-align:center;padding:30px">当前条件下没有事件</td></tr>';
 by("count").textContent=num(rows.length)+" 条记录　·　第 "+(page+1)+" / "+pages+" 页";
 by("prev").disabled=page===0;by("next").disabled=page>=pages-1;
}
function rules(){
 const l=data.limits,t=data.total;
 const grid=[["规则版本",data.version],["配置指纹",data.profile],["批次与环节",data.batches+" / "+data.stages],["活跃槽位上限",l.sessions],["每会话步骤",l.steps],["每会话写入",l.writes],["每会话响应体",bytes(l.bytes)],["空闲 / 最长",l.idle_seconds+" / "+l.lifetime_seconds+" s"],["事件窗口",l.events+" 条"]];
 by("rules").innerHTML='<h2>运行边界</h2><p>'+esc(data.title)+'　·　'+(mode==="demo"?"独立演示场景":"当前服务场景")+'</p><div class="ruleGrid">'+grid.map(([n,v])=>'<div>'+n+'<b>'+esc(v)+'</b></div>').join("")+'</div>'+
 '<h3>这组数据如何计算</h3><p>每个会话首次读取一个对象时计一次独立读取。列表按页去重，重复读取不会创建新记录。有效复核按首次写入计，重试只重放原回执。</p><p>一次闭环要求先提交复核，再从下游工单看到交接，最后重新读取原工单或原回执。同一份回执最多计一次。连续访问只能支持行为判断，不能证明已阻断攻击。</p>'+
 '<h3>本次启动累计</h3><p>工作区步骤 '+num(t.steps)+'　·　响应体 '+bytes(t.bytes)+'　·　过期 '+num(t.expired)+'　·　额度用尽 '+num(t.limited)+'　·　接入拒绝 '+num(t.refused)+'　·　处理失败 '+num(t.errors)+'</p>'+
 '<p>会话与近期事件只驻留在内存。事件不保存 IP、Cookie、原始输入、查询串或客户端标识。已过期的会话只保留最近 32 条摘要。字节统计包含工作区成功响应的正文，未包含头部、错误页和静态资源。</p>';
}
function render(){
 data=mode==="demo"?sample.frames[frame]:live;
 by("player").hidden=mode!=="demo";
 by("login").hidden=mode==="demo"||!!key;
 by("live").setAttribute("aria-pressed",String(mode==="live"));
 by("demo").setAttribute("aria-pressed",String(mode==="demo"));
 by("overview").hidden=!data||tab!=="overview";
 by("records").hidden=!data||tab==="rules";
 by("rules").hidden=!data||tab!=="rules";
 by("export").disabled=!data;
 by("subtitle").textContent=mode==="demo"?"独立演示 · 真实处理器录制的模拟访问，与实时会话分开统计。":"只读观测 · 数据来自本机合成工作区。";
 by("foot").textContent="";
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
 summary();graph(sessions());events();rules();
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
function navigate(n){
 tab=n;page=0;document.querySelectorAll(".nav").forEach(b=>b.classList.toggle("current",b.dataset.to===tab));render();
 window.scrollTo({top:0,behavior:"instant"});
}
async function refresh(){
 if(offline||mode!=="live"||pending||!key||document.hidden)return;
 pending=true;
 const ctrl=new AbortController(),timeout=setTimeout(()=>ctrl.abort(),6000);
 try{
  const response=await fetch("/control/snapshot",{headers:{Authorization:"Bearer "+key},cache:"no-store",credentials:"omit",redirect:"error",signal:ctrl.signal});
  if(mode!=="live")return;
  if(response.status===401){key="";live=null;notice("访问值无效或服务已重启，请使用新启动地址。");connect("未授权","off");render();return}
  if(!response.ok)throw new Error();
  live=await response.json();
  if(mode!=="live")return;
  connect("实时连接","on");notice("");render();
 }catch{
  if(mode==="live"){connect("连接中断","off");notice("暂时无法更新。已保留上次快照，稍后自动重试。")}
 }finally{clearTimeout(timeout);pending=false;}
}
function change(m){
 stop();mode=m;choice="";selected="";page=0;by("lookup").value="";notice("");
 if(mode==="live")connect(key?"连接中":"待连接");
 render();refresh();
}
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
by("graph").onclick=e=>{const b=e.target.closest("[data-receipt]");if(b&&b.dataset.receipt){stop();choice=b.dataset.receipt;render()}};
by("more").onclick=()=>{by("scope").value="one";by("category").value="all";navigate("records")};
by("scope").onchange=by("category").onchange=()=>{page=0;events()};
by("prev").onclick=()=>{page--;events()};by("next").onclick=()=>{page++;events()};
by("rows").onclick=e=>{const b=e.target.closest("[data-pick]");if(b){stop();selected=b.dataset.pick;by("lookup").value="";choice="";by("scope").value="one";navigate("overview")}};
by("export").onclick=()=>{
 if(!data)return;
 const url=URL.createObjectURL(new Blob([JSON.stringify({mode,snapshot:data},null,2)],{type:"application/json"}));
 const a=document.createElement("a");a.href=url;a.download="ouroboros-"+mode+"-"+data.at.replace(/[^0-9]/g,"").slice(0,14)+".json";a.click();
 setTimeout(()=>URL.revokeObjectURL(url),1000);
};
change(mode);
if(!offline){setInterval(refresh,3000);document.addEventListener("visibilitychange",refresh)}
})();
