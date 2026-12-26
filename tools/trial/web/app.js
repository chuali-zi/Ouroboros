"use strict";
const el=id=>document.getElementById(id);
const put=(id,text)=>{el(id).textContent=text;};
const decode=b=>Uint8Array.from(atob(b),c=>c.charCodeAt(0));
const utf8=b=>new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(b);
const names={accepted:"已通过",recheck:"需复测",pending:"待复核",round_limit:"到轮次上限",write_limit:"到写入上限"};
const rules=[
 ["first_write","首次登记","提交第一笔新决定，生成不可变回执。"],
 ["document_return","资料回查","依次读取交接单、复核联、下一站，再回到来源工单。"],
 ["handover_return","写入闭环","写入后打开下游单，再回看来源单或原回执。"],
 ["repeat_order","连续复测","原单派出复测单，第一张复测单又派出下一张。"]
];
const kinds={ticket:"工单详情",queue:"原单列表",followups:"复测清单",document:"交接资料",batch:"批次",receipt:"回执",review:"登记",request:"请求",session:"会话"};
const ns="http://www.w3.org/2000/svg";
let data=null,guest=null,view=null,body=null,ready=false;
let current={index:0,raw:"",readOnly:false};
let draft="",generation=0;
function node(tag,text,cls){
 const n=document.createElement(tag);
 if(text!==undefined)n.textContent=text;
 if(cls)n.className=cls;
 return n;
}
function svg(tag,attrs){
 const n=document.createElementNS(ns,tag);
 for(const [k,v] of Object.entries(attrs))n.setAttribute(k,String(v));
 return n;
}
function icon(id){
 const n=svg("svg",{class:"icon","aria-hidden":true});
 n.append(svg("use",{href:"#i-"+id}));return n;
}
function button(label,fn,cls="",id="",symbol=""){
 const b=node("button",label,cls);
 if(id)b.id=id;
 if(symbol)b.prepend(icon(symbol));
 b.onclick=fn;
 return b;
}
function open(label,id,cls="",key="",symbol=""){
 return button(label,()=>visit("open",id),cls,key,symbol);
}
function attach(wrap,arr){
 for(const [label,id,key] of arr)if(id)wrap.append(open(label,id,"",key));
}
function links(arr){
 const n=node("div",undefined,"links");attach(n,arr);
 if(n.childElementCount)body.append(n);
}
function note(heading,text,warn=false){
 const n=node("div",undefined,"acknowledgement"+(warn?" warn":""));
 n.append(node("h3",heading));
 if(text)n.append(node("p",text));
 body.append(n);
}
function heading(id,title,description,badge,wait=false){
 const head=node("div",undefined,"row");
 head.append(node("span",id,"id"),node("span",badge,"pill"+(wait?" wait":"")));
 body.append(head,node("h2",title));
 if(description)body.append(node("p",description));
}
function guide(title,text){
 put("guideTitle",title);put("hint",text);
}
function quantity(inv,latest=false){
 if(!inv)return;
 const q=node("div",undefined,"quantity");
 q.id="inventory";
 const pct=inv.listed>0?100*inv.counted/inv.listed:100;
 const chart=svg("svg",{viewBox:"0 0 112 112",class:"gauge","aria-hidden":true});
 chart.append(svg("circle",{class:"ring",cx:56,cy:56,r:46,stroke:"#d6e7db"}),
  svg("circle",{class:"ring",cx:56,cy:56,r:46,stroke:"#168367","stroke-linecap":pct?"round":"butt",transform:"rotate(-90 56 56)",pathLength:100,"stroke-dasharray":pct+" 100"}));
 const num=svg("text",{x:56,y:57});num.textContent=Math.floor(pct)+"%";
 const tip=svg("text",{x:56,y:76,class:"tip"});tip.textContent="清点进度";
 chart.append(num,tip);
 const summary=node("div"),n=node("strong",String(inv.counted));
 n.append(node("small"," / "+inv.listed+" 份"));
 summary.append(node("small",latest?"最新已核 / 登记量":"已核 / 登记量"),node("div"),node("p",inv.pending?"还有 "+inv.pending+" 份待核":"全部核齐",inv.pending?"open":""));
 summary.children[1].append(n);
 if(inv.round)summary.append(node("small",inv.gained?"本次补核 "+inv.gained+" 份":"本次没有新增"));
 const ref=node("div",undefined,"ref"),tag=node("div");
 tag.append(node("small","依据 · 第 "+inv.hop+" 站"),node("b",inv.reference));
 ref.append(tag,open("查看交接单",inv.reference,"link","reference","file"));
 q.append(chart,summary,ref);
 body.append(q);
}
function showTicket(t){
 const latest=view.current_inventory;
 const x=latest||view.inventory;
 const stage=t.stage+"　·　"+(t.round?"第 "+t.round+" 次复测":"第 "+t.cycle+" 轮");
 const initial=t.state==="pending";
 const badge=t.series?"复测"+(t.series==="pending"?"待办":names[t.series]):names[t.state];
 heading(t.id,t.label,t.asset+"　·　"+stage+"　·　"+t.batch,badge,(t.series||t.state)!=="accepted");
 if(t.note)body.append(node("p",t.note,"subinfo"));
 if(t.series){
  const desc=t.current?"最新 "+t.current+" · "+(t.series==="pending"?"等待复核":names[t.series]):"已停止派发下一张复测单";
  const prior=latest?"首次记录为 "+view.inventory.counted+" / "+view.inventory.listed+" 份。":"";
  note("首次结论保留　·　"+names[t.state],prior+desc,t.series==="round_limit"||t.series==="write_limit");
 }
 quantity(x,Boolean(latest));
 if(t.can_review){
  const bar=node("div",undefined,"actions"),favor=!x||x.pending>0;
  bar.append(button("标记复测",()=>visit("recheck",t.id),favor?"solid":"","recheck","redo"),
   button("复核通过",()=>visit("accepted",t.id),favor?"":"solid","accept","check"));
  body.append(bar);
 }else if(initial){
  note("只能查看",data.Limits.writes?"本会话的写入额度已用完。":"当前场景未开放复核写入。");
 }
 if((t.series||t.state)==="accepted"&&x?.pending)note("已登记通过，仍有待核附件","首次决定与实际清点数量分别留存。",true);
 if(t.handover)note("交接来源　·　"+t.handover.ticket,"上一笔结论为"+names[t.handover.decision]+"，可打开交接回执核对。");
 links([["原单",t.root,"root"],["最新复测单",t.current,"current"],[t.round?"下一张复测单":"首张复测单",t.followup!==t.current?t.followup:null,"child"],["查看回执",t.receipt,"receipt"],["交接回执",t.incoming,"incoming"],["随单资料",t.archive,"archive"],["同批工单",t.batch,"batch"],["上一张",t.prior!==t.root?t.prior:null,"prior"],["下一张",t.next,"next"]]);
 if(!guest.Active)return;
 if(t.series){
  guide("回查首次决定与最新进度","查看回执会读到首次提交时的记录。切换访客可对比另一个独立会话，当前会话的改动会保留。");
 }else if(!t.can_review&&initial){
  guide("不经写入也能回查",t.archive?"打开随单资料，依次读复核联、下一站和来源工单，观察资料回查信号。":"可通过同批和前后工单核对关系。");
 }else if(!initial){
  guide("本单已有结论","查看回执或打开原单核对结果。切换到另一个访客，可独立操作同一批工单。");
 }else if(x&&!x.pending){
  guide("附件已核齐","选择复核通过可结束本项。复测单的结论可从原单回查。也可以继续复测或离开。");
 }else if(x&&x.round>=data.Rounds){
  guide("已到本单轮次上限","继续标记复测只保留待核结论，不会再派单。也可以返回列表或结束体验。");
 }else if(data.Rounds){
  guide(x?"还有附件待核":"体验一次复测","标记复测将登记当前结论并按额度派发一张新单。"+(x?"也可先查交接依据，提前通过会保留差额。":"可随时离开。"));
 }else guide("查看本批工单","本场景只记录首次结论，不按次派发复测单。");
}
function showReceipt(r){
 const pending=Boolean(view.inventory?.pending)&&r.decision==="accepted";
 const separateRoot=r.root&&r.root!==r.ticket;
 heading(r.id,"复核回执",r.ticket+"　·　"+r.batch+"　·　登记时版本 "+r.revision,names[r.decision],r.decision==="recheck");
 note(r.followup?"已派发　"+r.followup:r.stop==="round_limit"?"已到复测上限":r.stop==="write_limit"?"写入额度已用完":pending?"通过时仍有待核附件":"登记结果已保留",r.note,pending||r.stop==="round_limit"||r.stop==="write_limit");
 quantity(view.inventory);
 const actions=node("div",undefined,"actions");
 if(r.followup)actions.append(open("处理复测单",r.followup,"solid","child","right"));
 if(separateRoot)actions.append(open("查看原单最新结果",r.root,r.followup?"":"solid","root"));
 if(!actions.childElementCount)actions.append(open("返回来源工单",r.ticket,"solid","source","file"));
 body.append(actions);
 links([["查看来源工单",separateRoot||r.followup?r.ticket:null,"source"],["查看交接工单",r.next,"next"],["本次归档",r.archive,"archive"],["查看批次",r.batch,"batch"]]);
 if(r.followup)guide("继续处理，或切换访客对照","打开新单后核对清点进度。切换到另一个访客时，不会带入这张复测单。");
 else guide("回到原单核对结果","回执保留登记时的事实，原单显示最新进度。重放最近的提交会取回同一份回执。");
}
function showSheet(x){
 const transfer=x.type==="transfer";
 heading(x.id,x.subject+" · "+(transfer?"交接单":"复核联"),x.sender+"　→　"+x.receiver+"　·　"+x.asset,"第 "+x.hop+" / "+data.Depth+" 站");
 const line=node("div",undefined,"sheetline");
 [["接收",x.before],["新增",x.added],["移交",x.after]].forEach(([k,v],i)=>{
  if(i)line.append(node("span",i===1?"＋":"＝"));
  const b=node("div");b.append(node("small",k+" / 份"),node("b",String(v)));line.append(b);
 });
 body.append(line);
 note("交接编号",x.input+"　→　"+x.output);
 const n=node("div",undefined,"actions");
 n.append(open(transfer?"核对复核联":"查看交接单",x.peer,transfer?"solid":"","peer","file"));
 if(x.next)n.append(open("下一站",x.next,transfer?"":"solid","next","right"));
 body.append(n);
 links([["来源工单",x.ticket,"source"],["上一站",x.prior,"prior"],["同批工单",x.batch,"batch"],["归档回执",x.receipt,"receipt"]]);
 guide("核对资料关系","在某一站打开交接单和复核联，再进入下一站并回到来源工单。只有按顺序读到关联资料才计一次回查。");
}
function showList(list,batch){
 const follow=Boolean(list.followups),page=list.page||1;
 const title=batch?list.stage:follow?"复测清单":"原单列表";
 heading(view.id,title,batch?list.asset+"　·　第 "+list.cycle+" 轮　·　"+list.note:"第 "+page+" / "+list.pages+" 页",batch?"同一批次":list.total+" 张");
 const rows=node("div",undefined,"listing");
 for(const t of list.items){
  const line=open("",t.id,"choice"),info=node("span");
  info.append(node("code",t.id),node("strong",t.label),node("small",t.asset+" · "+t.stage+(t.round?" · 第 "+t.round+" 次复测":"")));
  const badge=t.series?"复测"+(t.series==="pending"?"待办":names[t.series]):names[t.state];
  line.append(info,node("span",badge,"pill"+(t.state==="accepted"||t.series==="accepted"?"":" wait")));
  rows.append(line);
 }
 body.append(rows);
 if(batch)links([["上一批",list.previous,"prior"],["下一批",list.next,"next"]]);
 else{
  const pager=node("div",undefined,"row paging");
  for(const [title,n] of [["上一页",-1],["下一页",1]]){
   const b=button(title,()=>visit(follow?"followups":"queue","",page+n),"",n<0?"prev":"next");
   b.disabled=page+n<1||page+n>list.pages;
   pager.append(b);
  }
  body.append(pager);
 }
 guide("选择一张工单",follow?"复测清单按派发顺序保留，包括已办结的复测单。":"原单列表不会因派单而改变顺序。一个访客的决定不会改变另一位访客的记录。");
}
function observe(){
 const a=data.Actor?"B":"A";
 put("who","访客 "+a+" 的记录");
 put("access",!guest.Active?"已停止":data.Limits.writes?"可登记":"只读");
 put("budget","额度　"+guest.Steps+" / "+data.Limits.steps+" 步　·　"+(guest.Bytes/1024).toFixed(1)+" / "+data.Limits.bytes/1024+" KiB");
 el("totals").replaceChildren();
 for(const [k,v] of [["登记",guest.Reviews],["派单",guest.Issued],["回查",guest.Checks],["闭环",guest.Loops]]){
  const n=node("div",undefined,"tot");n.append(node("strong",String(v)),node("small",k));el("totals").append(n);
 }
 put("nMarks","已触发 "+data.Signals.length+" / 4");
 const marks=el("marks");
 const wasOpen=Array.from(marks.querySelectorAll("details[open]")).map(n=>n.id);
 marks.replaceChildren();
 for(const [rule,label,help] of rules){
  const item=data.Signals.find(x=>x.Rule===rule);
  const row=node("details",undefined,"signal"+(item?" hit":""));
  row.id="rule-"+rule;row.open=wasOpen.includes(row.id);
  const line=node("summary");
  line.append(node("i"),node("span",label),node("small",item?"第 "+item.Evidence.at(-1).step+" 步":"未触发"));
  row.append(line,node("p",help));
  if(item){
   const path=node("div",undefined,"points");
   for(const x of item.Evidence)path.append(node("span",x.step+" · "+x.object));
   row.append(path);
  }
  marks.append(row);
 }
 const list=el("facts");list.replaceChildren();
 for(const item of data.Last){
  const row=node("div",undefined,"fact");
  const text=item.Pending?"未齐通过":item.Outcome==="replay"?"幂等重放":item.Outcome==="expired"?"已过期":item.Code===200?kinds[item.Kind]||"查看":"状态 "+item.Code;
  row.append(node("small",String(item.Step).padStart(2,"0")),node("code",item.Object||"—"),node("span",text,item.Pending?"caution":""));
  list.append(row);
 }
}
function problem(t){el("alert").hidden=!t;put("alert",t);}
function render(x){
 if(x.Error){problem(x.Error);return;}
 problem("");
 data=x;view=data.View;guest=data.Guests[data.Actor];
 body=el("view");
 body.replaceChildren();
 el("workspace").hidden=false;
 put("title",view.title);
 put("version","版本 "+view.revision+"　·　已重放 "+guest.Replays+" 次");
 for(const [i,k] of ["a","b"].entries()){
  const g=data.Guests[i];
  el(k).setAttribute("aria-pressed",String(data.Actor===i));
  put("state"+k.toUpperCase(),g.State==="unused"?"未进入":g.State==="expired"?"已过期":!g.Active?"达到上限":g.Steps+" 步 · "+g.Reviews+" 笔");
 }
 el("followups").hidden=!guest.Issued;
 put("followups","复测清单 "+guest.Issued);
 el("retry").disabled=!data.CanReplay||!guest.Active;
 el("queue").disabled=el("followups").disabled=!guest.Active;
 const notice=el("notice");
 let message=data.Message;
 if(data.Replay)message="已重放最近提交。返回原回执，登记笔数不变。";
 if(!guest.Active)message=guest.State==="expired"?"本访客已过期。最后一页仅供查阅。":"已达到本访客的会话额度。最后一页仅供查阅。";
 notice.hidden=!message;notice.textContent=message;
 notice.classList.toggle("good",data.Replay&&guest.Active);
 if(view.ticket)showTicket(view.ticket);
 else if(view.receipt)showReceipt(view.receipt);
 else if(view.document)showSheet(view.document);
 else if(view.queue)showList(view.queue,false);
 else if(view.batch)showList(view.batch,true);
 if(!guest.Active){
  guide("当前访客已停止","可导出当前快照，切换访客，或重新开始体验。");
  for(const b of body.querySelectorAll("button"))b.disabled=true;
 }
 observe();
}
function visit(action,id="",page=0){
 if(!ready)return;
 const keyboard=el("view").contains(document.activeElement)&&document.activeElement.matches(":focus-visible");
 try{
  render(JSON.parse(globalThis.visitRoom(JSON.stringify({action,id,page}))));
  if(keyboard)el("view").focus({preventScroll:true});
  if(el("desk").getBoundingClientRect().top<0)el("desk").scrollIntoView({block:"start"});
 }catch{problem("操作未完成。请重新打开体验文件。");}
}
function start(spec){
 const x=JSON.parse(globalThis.createRoom(spec.raw,spec.index===0?2:1,spec.readOnly));
 if(x.Error)return x.Error;
 current=spec;
 render(x);
 return "";
}
function openDialog(){
 generation++;
 el("begin").disabled=false;
 const custom=current.index===3;
 draft=custom?current.raw:"";
 el("template").value=String(current.index);
 el("profile").value="";
 el("custom").hidden=!custom;
 put("origin",custom?"已选用当前导入的配置。可重新选择文件。":"仅使用合成规则，最多 32 KiB。");
 el("readOnly").checked=current.readOnly;
 el("setupError").hidden=true;
 el("dialog").showModal();
}
function bind(){
 for(const id of ["a","b"])el(id).onclick=()=>visit(id);
 el("queue").onclick=()=>visit("queue","",1);
 el("followups").onclick=()=>visit("followups","",1);
 el("retry").onclick=()=>visit("retry");
 el("jump").onclick=()=>el("observer").scrollIntoView();
 el("return").onclick=()=>el("desk").scrollIntoView();
 el("reset").onclick=el("settings").onclick=openDialog;
 el("cancel").onclick=()=>el("dialog").close();
 el("template").onchange=()=>{
  generation++;
  el("begin").disabled=false;
  const n=Number(el("template").value);
  el("custom").hidden=n!==3;
  el("readOnly").checked=n===2||n===3;
  el("setupError").hidden=true;
 };
 el("profile").onchange=()=>{generation++;el("begin").disabled=false;el("setupError").hidden=true;};
 el("readOnly").onchange=()=>{generation++;el("begin").disabled=false;};
 el("begin").onclick=async()=>{
  const call=++generation;
  const n=Number(el("template").value);
  const readOnly=el("readOnly").checked;
  function fail(msg){
   if(call!==generation||!el("dialog").open)return;
   put("setupError",msg);
   el("setupError").hidden=false;
  }
  const file=el("profile").files[0];
  if(n===3&&!file&&!draft){fail("请先选择场景配置。");return;}
  if(n===3&&file&&file.size>32768){fail("配置文件超过 32 KiB。");return;}
  el("begin").disabled=true;
  try{
   const raw=n===3?(file?utf8(await file.arrayBuffer()):draft):utf8(decode(templates[n]));
   if(call!==generation||!el("dialog").open||el("template").value!==String(n))return;
   const issue=start({index:n,raw,readOnly});
   if(issue){fail(issue);return;}
   el("dialog").close();
   window.scrollTo(0,0);
  }catch{fail("无法载入文件。请选择 UTF-8 编码的有效场景。");}
  finally{if(call===generation)el("begin").disabled=false;}
 };
 el("save").onclick=()=>{
  if(!ready)return;
  const raw=globalThis.roomExport();
  const x=JSON.parse(raw);
  if(x.Error){problem(x.Error);return;}
  const url=URL.createObjectURL(new Blob([raw],{type:"application/json"}));
  const link=node("a");link.href=url;link.download="ouroboros-trial.json";
  document.body.append(link);link.click();link.remove();
  setTimeout(()=>URL.revokeObjectURL(url),5000);
 };
}
async function boot(){
 const compressed=new Blob([decode(moduleGzip)]).stream().pipeThrough(new DecompressionStream("gzip"));
 const go=new Go();
 const {instance}=await WebAssembly.instantiate(await new Response(compressed).arrayBuffer(),go.importObject);
 go.run(instance).then(()=>{ready=false;problem("本地处理器已停止，请重新打开体验文件。");});
 if(typeof globalThis.createRoom!=="function")throw new Error("no engine");
 const issue=start({index:0,raw:utf8(decode(templates[0])),readOnly:false});
 if(issue)throw new Error("configuration");
 bind();
 for(const id of ["a","b","save","settings"])el(id).disabled=false;
 ready=true;
 put("offline","离线运行");
}
boot().catch(()=>{
 put("offline","无法加载");
 problem("本地引擎未能启动。请使用支持 WebAssembly 与 DecompressionStream 的新版浏览器，打开完整的 HTML 文件。");
});
