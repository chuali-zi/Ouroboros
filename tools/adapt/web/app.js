"use strict";
const el=id=>document.getElementById(id);
const set=(id,text)=>{el(id).textContent=text;};
const show=(id,on=true)=>{el(id).hidden=!on;};
const select=(button,on)=>button.setAttribute("aria-pressed",String(on));
const list=s=>Array.from(document.querySelectorAll(s));
function node(tag,text,cl){
 const n=document.createElement(tag);
 if(text!==undefined)n.textContent=text;
 if(cl)n.className=cl;
 return n;
}
const decode=b64=>Uint8Array.from(atob(b64),ch=>ch.charCodeAt(0));
const parse=bytes=>JSON.parse(new TextDecoder().decode(bytes));
const unavailable="无法运行本地规则。请使用支持 WebAssembly 及 DecompressionStream 的新版浏览器。";
const builtins=list(".examples button");
let template=null,exampleIndex=null;
let mode="examples",ready=false,version=0,state=null,room=null;
function clearResult(){
 version++;
 if(ready)fitClear();
 state=room=null;
 rotation.clear();
 template=null;exampleIndex=null;
 show("columnPlan",false);el("blank").disabled=true;
 show("comparePanel",false);el("pin").disabled=true;el("sampleData").disabled=true;
 for(const k of ["columnGrid","templateGrid","differences"])el(k).replaceChildren();
 set("compCount","");set("columnTitle","");
 el("file").value="";
 el("columns").value="";
 for(const id of ["proof","notes","route","actions","card","counts","choices","reviewList"])el(id).replaceChildren();
 for(const id of ["title","site","first","assetList","station","detail","next","industry","origin","process","digest","command","sourceType","trialNote","observed","roots","sheets","rounds","ordinal"])set(id,"");
 for(const b of builtins)select(b,false);
 for(const k of ["save","audit","variant","snapshot","pack"])el(k).disabled=true;
 show("reviewNote",false);show("scopePanel",false);set("scopeTitle","");
 show("output",false);show("pending");show("error",false);set("error","");
 set("waitTitle","等待本地输入");
 set("waitText","选择合成样例，或只给字段名进行首次适配。");
 return version;
}
function reject(msg){
 clearResult();
 set("waitTitle","未生成场景");
 set("waitText","当前没有可用的下载或试走结果。");
 set("error",msg);show("error");
}
function metric(id,n,s){
 const out=el(id);
 out.replaceChildren(document.createTextNode(n.toLocaleString("en-US")),node("small",s));
}
function stage(i){
 const {p}=state,t=p.stages[i];
 for(const [n,b] of list("#route button").entries())select(b,n===i);
 set("station",p.trail.stations[i]+"　·　"+t.title);
 set("ordinal",(i+1)+" / "+p.stages.length);
 set("detail",t.note);
 set("next","复查时　"+p.followup.checks[i].note);
}
function fact(k,v){el("proof").append(node("dt",k),node("dd",v));}
function result(transfer,source){
 const packet=JSON.parse(transfer);
 if(packet.error){reject(packet.error);return;}
 const data=decode(packet.Profile),report=decode(packet.Review);
 const p=parse(data),r=parse(report);
 const number=packet.Current, flows=packet.Choices, many=flows.length>1;
 const suffix=many?"-"+flows[number-1].directory:"";
 state={data,report,p,r,source,suffix,number};room=null;
 rotation.clear();
 const active=comparison("show");
 show("scopePanel",many);
 el("pack").disabled=!many;
 el("choices").replaceChildren();
 if(many){
  set("scopeTitle","已分开生成 "+flows.length+" 条流程");
  for(const item of flows){
   const b=node("button");
   b.append(node("b",String(item.index).padStart(2,"0")+"　"+item.equipment.join(" · ")),node("small",item.steps.join(" → ")));
   if(active[item.index-1])b.append(node("small",active[item.index-1].Load+"　·　"+active[item.index-1].Shifts));
   select(b,item.index===number);
   b.onclick=()=>{
    if(!state||state.number===item.index)return;
    try{result(fitChoose(item.index),source);}
    catch{reject("无法切换流程，请重新生成。");}
   };
   el("choices").append(b);
  }
 }
 show("pending",false);show("output");
 set("industry",r.industry);set("origin",source);
 set("title",p.title);set("site",p.site);
 metric("roots",r.synthetic_tickets,"张");metric("sheets",r.initial_documents,"份");metric("rounds",p.followup.rounds,"轮");
 set("process",r.process);el("route").replaceChildren();
 p.stages.forEach((t,i)=>{
  const b=node("button");
  b.append(node("small",String(i+1).padStart(2,"0")),document.createTextNode(t.title));
  b.onclick=()=>stage(i);
  if(i){const arrow=node("span","›");arrow.setAttribute("aria-hidden","true");el("route").append(arrow);}
  el("route").append(b);
 });
 // Prefer the first domain-specific check over the generic handover.
 const target=p.stages.findIndex(t=>/排水|运输交接|拣配|巡检|保养|通风/.test(t.title)&&t.title!=="设备巡检");
 stage(target>=0?target:1);
 set("assetList",p.lines.join("　/　"));
 const x=r.example;
 set("first","首单清点　"+x.ticket+"　·　共 "+x.listed+" 份");
 el("counts").replaceChildren();
 x.counts.forEach((n,i)=>{
  if(i)el("counts").append(node("span","→"));
  el("counts").append(node("b",String(n)));
 });
 el("proof").replaceChildren();el("notes").replaceChildren();
 fact("行业",r.industry+" · "+r.basis);
 fact("对象",r.assets);fact("环节",r.process);fact("班次",r.shifts);
 fact("附件",r.load+"，每轮最多补 "+p.inventory.per_check+" 份");
 fact("交接",p.trail.stations.join(" → "));
 fact("首次核验","已检查 "+x.children.length+" 张派生单、重复提交和两个会话的隔离");
 const notes=r.review_notes||[];
 el("reviewList").replaceChildren(...notes.map(s=>node("li",s)));
 show("reviewNote",notes.length>0);
 for(const item of [...notes,...r.summary])el("notes").append(node("li",item));
 el("notes").append(node("li","每组至少三张不同工单才能支持一个对象类别或班次。完整流程合计要覆盖至少三分之二可关联工单，附件档在各组内单独核算。"));
 set("digest","场景 "+r.scenario_id+"　/　变体 "+r.variant);
 set("sourceType",notes.length?"账本试走通过　·　请先复核提示":"账本试走通过　·　业务仍需确认");
 set("command","ouroboros serve -scenario ouroboros-adapt-"+r.code+suffix+".json");
 for(const k of ["save","audit","variant","snapshot"])el(k).disabled=false;
 el("variant").disabled=r.variant>=9999;
 el("actions").replaceChildren();el("card").replaceChildren();set("trialNote","");set("observed","");
 tab("flow");
}
function importSample(bytes,source,sector="auto"){
 try{result(fitImport(bytes,sector),source);}
 catch{reject("样本处理失败，未保留结果。请检查输入格式。");}
 finally{bytes.fill(0);}
}
function sample(i){
 if(!ready)return;
 clearResult();
 const b=builtins.find(b=>Number(b.dataset.i)===i);
 const name=Array.from(b.childNodes).find(n=>n.nodeType===3).textContent.trim();
 importSample(decode(templates[i]),"合成样例 · "+name);
 select(b,true);
 exampleIndex=i;el("sampleData").disabled=false;
 const explanation={
  7:"一张表有六张排水单和三张运输单。两组顺序不同，设备、岗位、凭据和附件档分开提取。",
  8:"九张单的环节完全相同。泵组和矿卡各自有稳定且不同的附件档，因此分开生成。",
  5:"只读字段名。可以确认矿业，不能从表头还原设备或真实交接顺序。",
  6:"这张表同时出现矿业和医疗设备领域的特征列，适配器应停止生成。"
 };
 set("demoNote",explanation[i]||"可以下载公开的合成样本，核对设备类别、环节顺序和每一步的交接凭据。");
}
function switchTo(next){
 if(!ready)return;
 clearResult();mode=next;
 for(const b of list("#sources button"))select(b,b.id===mode);
 show("demo",mode==="examples");show("own",mode!=="examples");
 show("fileInput",mode==="local");show("headerInput",mode==="fields");
 el("sector").value="auto";
 if(mode==="examples")sample(7);
 else if(mode==="fields")set("waitText","只提供字段名时，生成行业基础流程。");
 else set("waitText","选择一个已获授权的本地样本。不会显示文件名或原始记录。");
}
function planFor(bytes){
 try{return JSON.parse(fitColumns(bytes));}
 finally{bytes.fill(0);}
}
function fillColumns(plan,names){
 const group=el(names?"templateGrid":"columnGrid");
 group.replaceChildren();
 for(const r of plan.rows){
  const kind=r.needed?"key":r.role==="行业线索"?"hintOnly":r.role==="其他"?"drop":"";
  const d=node("div",undefined,"field "+kind);
  const label=names?names[r.index-1]:r.role;
  const note=(r.needed?"需合成值 · ":"")+r.use;
  d.append(node("span",String(r.index).padStart(2,"0")),node("b",label),node("small",note));
  group.append(d);
 }
}
function header(){
 if(!ready||mode!=="fields")return;
 // Process the header only, before any attempt at generating a scenario.
 const input=el("columns").value.trim().replace(/[，、]/gu,",");
 clearResult();
 if(!input){reject("请先提供一个或多个字段名。");return;}
 try{
  const encoder=new TextEncoder();
  const plan=planFor(encoder.encode(input));
  if(plan.error){reject(plan.error);return;}
  const canonical=planFor(encoder.encode(plan.skeleton));
  if(canonical.error){reject("未生成可用的表头模板。");return;}
  importSample(encoder.encode(input),"仅字段名",el("sector").value);
  // Only the plan is useful on weak evidence. A mixed input must never
  // retain a prior scenario or permit an export of the old template.
  if(!state && (plan.industry!=="待核实"||el("sector").value!=="auto"))return;
  template=plan.skeleton;
  set("columnTitle","按原表列序显示　·　行业"+(plan.industry==="待核实"?"待核实":"为"+plan.industry)+"　·　"+(plan.ready?"三项流程字段均已识别":"模板已补齐流程字段"));
  fillColumns(plan,null);fillColumns(canonical,template.trim().split(","));
  show("columnPlan");el("blank").disabled=false;
 }catch{reject("表头预检失败，请检查列名与分隔符。");}
}
function comparison(action){
 if(!ready)return [];
 const info=JSON.parse(fitCompare(action));
 if(info.error){set("refSummary",info.error);return [];}
 const before=info.Base||[],active=info.Active||[],changes=info.Diff||[];
 const on=before.length>0;
 el("refBox").classList.toggle("active",on);
 show("forget",on);
 set("refSummary",on?"已暂存 "+before[0].Industry+" · "+before.length+" 条流程 · 变体 "+before[0].Variant+"。仅保留规则摘要。点击清空会一并移除。":"将本批的规则留作对照，换一份样本后查看差异。只在当前页面保留。");
 set("pin",on?"改用本批作对照":"用本批作对照");
 el("pin").disabled=!state;
 const box=el("differences");box.replaceChildren();
 show("comparePanel",changes.length>0);
 const count=changes.filter(x=>x.Status!=="规则一致"&&x.Status!=="仅更换合成批次").length;
 set("compCount",changes.length?(count?"需核对 "+count+" 项":"业务规则未变"):"");
 for(const x of changes){
  const stable=x.Status==="规则一致"||x.Status==="仅更换合成批次";
  const d=node("div",undefined,stable?"difference":"difference attention");
  const h=node("div",undefined,"changeHead");
  const ix=n=>String(n).padStart(2,"0");
  const indexes=[x.Previous?"对照 "+ix(x.Previous):"",x.Current?"本批 "+ix(x.Current):""].filter(Boolean);
  h.append(node("small",indexes.join(" → ")),node("b",x.Object),node("strong",x.Status));
  d.append(h);
  for(const line of x.Details)d.append(node("div",line,"delta"));
  box.append(d);
 }
 return active;
}
async function file(f){
 if(!ready||mode!=="local"||!f)return;
 const token=clearResult();
 const sector=el("sector").value;
 if(f.size>1048576){reject("文件超过 1 MiB，请先减少样本量。");return;}
 set("waitTitle","正在本机提取类别");
 try{
  const data=new Uint8Array(await f.arrayBuffer());
  if(token!==version){data.fill(0);return;}
  importSample(data,"本地样本",sector);
 }catch{if(token===version)reject("无法读取本机文件。");}
}
function tab(name){
 if(!state)return;
 for(const b of list("#tabs button")){
  const on=b.dataset.tab===name;
  select(b,on);show(b.dataset.tab,on);
 }
 if(name==="visit"&&!room)visit("begin");
 if(name==="rotation")rotation.enter();
}
function action(label,what,id="",primary=false){
 const b=node("button",label,primary?"primary":"");
 b.onclick=()=>visit(what,id);
 el("actions").append(b);
}
function open(label,id,primary){if(id)action(label,"open",id,primary);}
function paint(s){
 room=s;
 select(el("a"),s.Actor===0);select(el("b"),s.Actor===1);
 const v=s.View,t=v.ticket,r=v.receipt,d=v.document,x=v.inventory,g=s.Guests[s.Actor];
 const box=el("card"),row=node("div",undefined,"row");
 box.replaceChildren();el("actions").replaceChildren();
 el("trialNote").className="";
 const root=state.r.example.ticket;
 row.append(node("b",v.id,"id"),node("span",d?"交接资料":r?"复核回执":t?.round?"派生工单":"原始工单","badge"));
 box.append(row);
 if(t){
  box.append(node("h3",t.label),node("p",t.asset+"　·　"+t.stage+"　·　"+t.batch),node("p",t.note));
  if(t.can_review){
   action("标记复测","recheck",t.id,true);
   action("复核通过","accepted",t.id);
  }
  open("打开复测单",t.followup,true);
  if(t.current&&t.current!==t.followup&&t.current!==t.id)open("查看最新单",t.current);
  open("查看回执",t.receipt);open("派发回执",t.incoming);
  if(x)open("核对移交单",x.reference);
  if(t.id!==root)open("回到原单",root);
  set("trialNote",t.can_review?"可选择复测或直接通过，也可在此停止。切换访客检查原有数量。":"已登记。原单和当时的回执保留首次结论。");
 } else if(r){
  box.append(node("h3",r.decision==="recheck"?"已登记复测":"已登记通过"),node("p",r.note),node("p","来源　"+r.ticket));
  open("打开复测单",r.followup,true);
  open("回到原单",root,!r.followup);
  if(r.ticket!==root)open("回到来源",r.ticket);
  set("trialNote",s.Replay?"已重放上次回执，未新增登记。":r.followup?"派单已发生。只有打开新单后才能看到这一轮的清点进度。":"本次登记未派发新单。");
 } else if(d){
  box.append(node("h3",d.subject),node("p",d.sender+" → "+d.receiver+"　·　第 "+d.hop+" 站"),
   node("div",d.before+" + "+d.added+" = "+d.after+" 份","num"));
  open("核对另一联",d.peer,true);open("下一站",d.next);open("上一站",d.prior);open("回到原单",d.ticket);
  set("trialNote","核对交接双方、附件增量与来源工单。只读不会增加派单。");
 }
 if(x){
  box.append(node("div",(r?"登记时":"本单已核")+" "+x.counted+" / "+x.listed+" 份","num"));
  if(v.current_inventory)box.append(node("p","最近派生单已核 "+v.current_inventory.counted+" / "+v.current_inventory.listed+" 份"));
  if(r?.decision==="accepted"&&x.pending>0)box.append(node("p","通过时仍有 "+x.pending+" 份未核齐。"));
 }
 if(s.CanReplay)action("重试上次登记","retry");
 set("observed","本访客　"+g.Steps+" 步 · "+g.Issued+" 张派单 · "+g.Replays+" 次重放");
 if(s.Status!==200){el("trialNote").className="warn";set("trialNote",s.Message||"操作未完成，请重新试走。");}
}
function visit(what,id=""){
 if(!ready||!state)return;
 try{
  const x=JSON.parse(fitVisit(what,id));
  if(x.error){set("trialNote",x.error);return;}
  if(what==="export"){download("ouroboros-adapt-trial.json",decode(x.Snapshot));return;}
  paint(x);
 }catch{set("trialNote","试走中断，请重新试走。");}
}
// Rotation has its own two Go ledgers. Keep only the displayed state, one
// original receipt and each visitor's selected line in this presentation.
const rotation=(()=>{
 let actor="A",slots={A:1,B:1},plan=null,view=null,receipt=null;
 const labels={partial:"本岗续核",forward:"交接下一岗",return:"退回上一岗",archive:"归档并开新单"};
 const warnings={
  start:"首岗不能退回。",invalid:"本次操作无效，请核对设备组和回执。",
  gap:"登记序号不连续，请核对当前进度。",conflict:"这笔登记与原动作不同，未重新办理。",
  expired:"这笔回执已移出最近 8 笔。",missing:"还没有这笔回执。"
 };
 function wipe(){
  plan=view=receipt=null;
  show("rotBody",false);show("rotHistory",false);show("rotCarry",false);
  el("rotProgress").value=0;el("rotProgress").max=1;
  for(const id of ["Line","Stats","Job","Source","Route","Station","Count","Checks","Carry","Advance","Next","Terms","Status","Pick","Receipt"]){
   el("rot"+id).replaceChildren();
  }
  for(const id of ["Advance","Return","Stop","Replay","Restart"])el("rot"+id).disabled=true;
 }
 function clear(){
  actor="A";slots={A:1,B:1};wipe();
  select(el("rotA"),true);select(el("rotB"),false);show("rotProblem",false);
 }
 function matches(p){
  const s=state.p;
  return p.profile===state.r.scenario_id&&p.title===s.title&&p.max_pending===s.inventory.max_pending&&p.per_check===s.inventory.per_check&&
   p.lines.length===s.lines.length&&p.lines.every((v,i)=>v===s.lines[i])&&
   p.stages.length===s.stages.length&&p.stages.every((t,i)=>t.title===s.stages[i].title&&
    t.station===s.trail.stations[i]&&t.check===s.stages[i].checks[0]&&t.evidence===s.stages[i].checks[1]);
 }
 const count=(n,min,max)=>Number.isSafeInteger(n)&&n>=min&&n<=max;
 function jobOK(j){
  return count(j.slot,1,plan.lines.length)&&count(j.id,1,Number.MAX_SAFE_INTEGER)&&count(j.source,0,j.id-1)&&
   count(j.stage,1,plan.stages.length)&&count(j.total,1,plan.max_pending)&&count(j.checked,0,j.total-1)&&
   count(j.returns,0,64)&&typeof j.carried==="boolean";
 }
 function read(line){
  const x=JSON.parse(fitRotation(actor,line));
  if(line==="plan"||line==="restart"){
   if(x.status!=="ok"||!matches(x.plan))throw Error();
   plan=x.plan;
  }
  const v=x.view,r=x.receipt;
  if(!["open","stopped","exhausted"].includes(v.phase)||v.limit!==64||!count(v.step,0,v.limit)||
     !count(v.returns,0,v.step)||!count(v.archived,0,v.step)||v.jobs.length!==plan.lines.length||
     !v.jobs.every((j,i)=>j.slot===i+1&&jobOK(j)))throw Error();
  if(r&&(!count(r.step,Math.max(1,v.step-7),v.step)||!jobOK(r.before)||!jobOK(r.after)||r.before.slot!==r.after.slot||
     !["advance","return"].includes(r.action)||!Object.hasOwn(labels,r.kind)||!count(r.added,0,plan.per_check)))throw Error();
  if(x.status==="replayed"||x.status==="ok"&&!x.plan){
   const expected=line.startsWith("read ")?"read "+r.step:r.step+" "+r.before.slot+" "+r.action;
   if(line!==expected)throw Error();
  }else if(r)throw Error();
  return x;
 }
 function job(){
  const j=view.jobs[slots[actor]-1],i=j.stage-1,s=plan.stages[i],next=plan.stages[i+1];
  const open=view.phase==="open",left=j.total-j.checked,n=Math.min(plan.per_check,left);
  el("rotLine").value=String(j.slot);
  set("rotJob","工单 "+j.id);
  set("rotSource",j.source?"上一班 · 工单 "+j.source:"首班");
  el("rotRoute").replaceChildren(...plan.stages.map((stage,k)=>{
   const item=node("li",stage.title,k<i?"done":"");
   if(k===i)item.setAttribute("aria-current","step");
   return item;
  }));
  set("rotStation","第 "+j.stage+" / "+plan.stages.length+" 岗　"+s.station);
  set("rotCount","本岗已核 "+j.checked+" / "+j.total+" 份");
  el("rotProgress").max=j.total;el("rotProgress").value=j.checked;
  set("rotChecks",s.check+"　·　"+s.evidence);
  const notes=[];
  if(j.carried)notes.push("上一班有退回，本单 "+j.total+" 份含 1 份额外复核记录。");
  if(j.returns)notes.push("本单已退回 "+j.returns+" 次，下一班加核 1 份，不重复累加。");
  set("rotCarry",notes.join(""));show("rotCarry",notes.length>0);
  set("rotAdvance","核对 "+n+" 份"+(left>n?"":next?"并交接":"并归档"));
  el("rotAdvance").disabled=el("rotStop").disabled=!open;
  el("rotReturn").disabled=!open||i===0;
  const destination=next?"核齐后交给"+next.station+"。":"核齐后归档，同组立即开出下一班新单。";
  const ended=view.phase==="stopped"?"已主动停止":"已用完 "+view.limit+" 笔额度";
  const resume=view.step?"可查阅或重试已有回执，重新开始后可再次登记。":"重新开始后可以登记。";
  set("rotNext",open?destination:"访客 "+actor+" "+ended+"。"+resume);
  el("rotNext").classList.toggle("ended",!open);
  set("rotTerms",!open?"":!i?"首岗不能退回。末岗归档后同组开新单。":
    "退回会放弃本岗进度，上一岗从头核对。"+(j.returns?"":"下一班加核 1 份。"));
 }
 function describe(r){
  const a=r.before,b=r.after;
  switch(r.kind){
   case "return":return "已退回"+plan.stages[b.stage-1].station+"，从头核对。";
   case "partial":return "本次核对 "+r.added+" 份，本岗还差 "+(b.total-b.checked)+" 份。";
   case "forward":return "本岗核齐，已交给"+plan.stages[b.stage-1].station+"。";
   case "archive":return "工单 "+a.id+" 已归档，下一班接手工单 "+b.id+"。"+(b.carried?"新单加核 1 份。":"");
  }
 }
 function history(){
  const r=receipt,box=el("rotReceipt"),pick=el("rotPick");
  show("rotEmpty",!view.step&&view.phase==="open");show("rotHistory",view.step>0);
  box.replaceChildren();pick.replaceChildren();el("rotReplay").disabled=!r;
  if(!view.step)return;
  // Only step numbers are inferred from the window. All receipt content,
  // including the original retry arguments, comes from the ledger.
  if(!r)pick.add(new Option("请选择",""));
  for(let n=view.step;n>Math.max(0,view.step-8);n--){
   pick.add(new Option("第 "+n+" 笔"+(n===view.step?" · 最新":""),String(n)));
  }
  if(!r)return;
  pick.value=String(r.step);
  const a=r.before,b=r.after;
  const head=node("div",undefined,"row");
  head.append(node("b","第 "+r.step+" 笔 · "+labels[r.kind]),node("span",plan.lines[a.slot-1]));
  function snapshot(label,j){
   const row=node("p",undefined,"row");
   row.append(node("span",label+"　工单 "+j.id+" · "+plan.stages[j.stage-1].station),
    node("span","已核 "+j.checked+" / "+j.total+" 份"));
   return row;
  }
  let note="本次核对 "+r.added+" 份。";
  if(r.kind==="return")note=(a.checked?"放弃本岗已核的 "+a.checked+" 份进度。":"")+"上一岗从头核对，本单累计退回 "+b.returns+" 次。";
  if(r.kind==="archive"&&b.carried)note+="下一班加核 1 份。";
  box.append(head,snapshot("登记前",a),snapshot("登记后",b),node("p",note));
 }
 function notice(message,warn=false){
  set("rotStatus",message);el("rotStatus").classList.toggle("warn",warn);
 }
 function run(line){
  if(!ready||!state||el("rotation").hidden)return;
  const focused=document.activeElement;
  try{
   const x=read(line),loading=line==="plan"||line==="restart";
   if(loading){
    if(line==="restart")slots[actor]=1;
    el("rotLine").replaceChildren(...plan.lines.map((name,i)=>new Option(name,String(i+1))));
   }
   const selected=line==="stop"&&receipt?receipt.step:x.view.step;
   view=x.view;receipt=x.receipt||null;
   if((loading||line==="stop")&&view.step){
    const recent=read("read "+selected);
    if(recent.status!=="ok")throw Error();
    receipt=recent.receipt;view=recent.view;
   }
   show("rotProblem",false);show("rotBody");el("rotRestart").disabled=false;
   set("rotStats","登记 "+view.step+" / "+view.limit+" 笔 · 归档 "+view.archived+" 张 · 退回 "+view.returns+" 次");
   job();history();
   if(Object.hasOwn(warnings,x.status))notice(warnings[x.status],true);
   else if(x.status==="replayed")notice("已重放第 "+receipt.step+" 笔原回执，未新增登记。");
   else if(line.startsWith("read "))notice("已读取第 "+receipt.step+" 笔原回执，当前工单不变。");
   else if(line==="stop")notice("");
   else if(loading)notice(line==="restart"?"访客 "+actor+" 已重新开始。":"");
   else if(receipt)notice("第 "+receipt.step+" 笔　"+describe(receipt));
   else notice("本次未登记，请核对当前进度。",true);
   if(focused?.disabled||focused===el("rotReload"))el("rotNext").focus();
  }catch{
   wipe();show("rotProblem");
   el("rotReload").focus();
  }
 }
 function decide(action){
  if(view?.phase==="open")run((view.step+1)+" "+slots[actor]+" "+action);
 }
 for(const who of ["A","B"])el("rot"+who).onclick=()=>{
  if(!state||actor===who)return;
  actor=who;select(el("rotA"),who==="A");select(el("rotB"),who==="B");
  run("plan");
 };
 el("rotLine").onchange=()=>{
  const slot=Number(el("rotLine").value);
  if(!view)return;
  if(!count(slot,1,view.jobs.length)){el("rotLine").value=String(slots[actor]);notice(warnings.invalid,true);return;}
  slots[actor]=slot;job();notice("当前为"+plan.lines[slot-1]+"，查看设备组不增加登记。");
 };
 el("rotPick").onchange=()=>{
  const n=Number(el("rotPick").value);
  if(!view)return;
  if(!count(n,Math.max(1,view.step-7),view.step)){history();notice(warnings.invalid,true);return;}
  run("read "+n);
 };
 el("rotReplay").onclick=()=>{if(receipt)run(receipt.step+" "+receipt.before.slot+" "+receipt.action);};
 el("rotAdvance").onclick=()=>decide("advance");
 el("rotReturn").onclick=()=>decide("return");
 el("rotStop").onclick=()=>run("stop");
 el("rotRestart").onclick=()=>run("restart");
 el("rotReload").onclick=()=>run("plan");
 // Holding Enter must not submit a series of new decisions.
 el("rotation").onkeydown=e=>{if(e.repeat&&e.key==="Enter"&&e.target.tagName==="BUTTON")e.preventDefault();};
 return {clear,enter:()=>{if(!view)run("plan");}};
})();
function download(name,bytes,type="application/json"){
 const a=node("a"),u=URL.createObjectURL(new Blob([bytes],{type}));
 a.href=u;a.download=name;document.body.append(a);a.click();a.remove();
 setTimeout(()=>URL.revokeObjectURL(u),5000);
}
el("clear").onclick=()=>{if(ready){clearResult();comparison("release");el("sector").value="auto";set("waitTitle","当前结果已清空");}};
for(const b of builtins)b.onclick=()=>sample(Number(b.dataset.i));
for(const b of list("#sources button"))b.onclick=()=>switchTo(b.id);
for(const b of list("#tabs button"))b.onclick=()=>tab(b.dataset.tab);
el("try").onclick=()=>tab("visit");
el("variant").onclick=()=>{
 if(!state||!ready)return;
 const {r,source}=state;
 try{result(fitVariant(r.variant+1),source);}catch{reject("无法重新生成场景。");}
};
el("sector").onchange=()=>{
 const v=el("columns").value;
 clearResult();if(mode==="fields")el("columns").value=v;
};
el("columns").oninput=()=>{
 if(state||template||!el("error").hidden){const v=el("columns").value;clearResult();el("columns").value=v;}
};
el("generate").onclick=header;
el("exampleHeader").onclick=()=>{
 el("sector").value="auto";el("columns").value="mine_site,haul_bench,mine_work_order,equipment_type,shift,step_no,stage,attachment_count,contact";
 header();
};
el("blank").onclick=()=>{if(template)download("ouroboros-blank.csv",new TextEncoder().encode(template),"text/csv;charset=utf-8");};
el("pin").onclick=()=>{if(state)comparison("pin");};
el("forget").onclick=()=>comparison("release");
el("sampleData").onclick=()=>{
 if(exampleIndex===null||mode!=="examples")return;
 const json=[4,5,6].includes(exampleIndex);
 download("example-"+["mine-drainage","mine-haulage","warehouse","factory","equipment","mine-fields","mixed-fields","mine-branches","mine-loads"][exampleIndex]+(json?".json":".csv"),decode(templates[exampleIndex]),json?"application/json":"text/csv;charset=utf-8");
};
el("open").onclick=()=>el("file").click();
el("file").onchange=()=>file(el("file").files[0]);
el("template").onclick=()=>download("demo-mine-drainage.csv",decode(templates[0]),"text/csv;charset=utf-8");
for(const k of ["dragover","drop"])window.addEventListener(k,e=>e.preventDefault());
el("drop").ondragover=e=>{e.preventDefault();el("drop").classList.add("drag");};
el("drop").ondragleave=()=>el("drop").classList.remove("drag");
el("drop").ondrop=e=>{
 e.preventDefault();el("drop").classList.remove("drag");
 if(e.dataTransfer.files.length!==1){reject("每次请选择一份样本。");return;}
 file(e.dataTransfer.files[0]);
};
el("pack").onclick=()=>{
 if(!state||!state.suffix)return;
 try{
  const v=JSON.parse(fitPack());
  if(v.error){set("sourceType",v.error);return;}
  download("ouroboros-adapt-flows.zip",decode(v.Archive),"application/zip");
 }catch{set("sourceType","无法生成本地打包文件。");}
};
el("save").onclick=()=>{if(state)download("ouroboros-adapt-"+state.r.code+state.suffix+".json",state.data);};
el("audit").onclick=()=>{if(state)download("ouroboros-adapt-review"+state.suffix+".json",state.report);};
el("restart").onclick=()=>visit("begin");
el("snapshot").onclick=()=>visit("export");
for(const id of ["a","b"])el(id).onclick=()=>visit(id);
function failRuntime(){
 ready=false;reject(unavailable);
 for(const b of list("button"))b.disabled=true;
 set("runtime","未能载入");
}
async function boot(){
 for(const b of list("button"))b.disabled=true;
 const data=new Blob([decode(moduleGzip)]).stream().pipeThrough(new DecompressionStream("gzip"));
 const go=new Go();
 const {instance}=await WebAssembly.instantiate(await new Response(data).arrayBuffer(),go.importObject);
 go.run(instance).then(failRuntime,failRuntime);
 if(typeof globalThis.fitImport!=="function")throw new Error("runtime unavailable");
 ready=true;
 for(const b of list("button"))b.disabled=false;
 set("runtime","仅本机处理");
 sample(7);
}
boot().catch(failRuntime);
