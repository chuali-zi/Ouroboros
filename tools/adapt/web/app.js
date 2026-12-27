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
