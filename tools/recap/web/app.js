"use strict";
const el=id=>document.getElementById(id);
const put=(id,value)=>{el(id).textContent=value;};
function node(tag,txt,cls){
 const n=document.createElement(tag);
 if(txt!==undefined)n.textContent=txt;
 if(cls)n.className=cls;
 return n;
}
const decode=b=>Uint8Array.from(atob(b),c=>c.charCodeAt(0));
const utf8=b=>new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(b);
const format=n=>n.toLocaleString("en-US");
const state=x=>!x.Visible?"missing":x.Visible===x.Path.length?"complete":"partial";
const labels={complete:"可逐步核对",partial:"部分覆盖",missing:"仅剩摘要"};
const pageSize=6;
let data=null,kind=-1,page=0,ready=false,generation=0;
function problem(text){
 data=null;
 put("error",text);
 el("error").hidden=false;
 el("board").hidden=el("mode").hidden=true;
 el("preview").disabled=el("save").disabled=true;
 for(const id of ["chains","summary","groups","actions"])el(id).replaceChildren();
 el("summary").hidden=true;
}
function renderGroups(){
 const box=el("groups");
 box.replaceChildren();
 data.Groups.forEach((g,i)=>{
  const button=node("button");
  button.append(node("span",g.Label),node("strong",format(g.Total)),node("small","可核对 "+format(g.Complete)+" 条"));
  button.setAttribute("aria-pressed",String(kind===i));
  button.onclick=()=>{
   kind=kind===i?-1:i;page=0;
   renderGroups();renderPaths();el("groups").children[i].focus({preventScroll:true});
  };
  box.append(button);
 });
}
function guest(n){return data.Trial?(n===1?"访客 A":"访客 B"):"会话 "+String(n).padStart(2,"0");}
function renderPaths(){
 if(!data)return;
 const filter=el("status").value,session=Number(el("session").value);
 const paths=data.Findings.filter(x=>(!session||x.Session===session)&&(kind===-1||x.Kind===kind)&&(filter==="all"||state(x)===filter));
 const pages=Math.max(1,Math.ceil(paths.length/pageSize));
 page=Math.max(0,Math.min(page,pages-1));
 const box=el("chains");
 box.replaceChildren();
 if(paths.length===0)box.append(node("p",data.Findings.length?"当前筛选条件下没有信号，可切换类型或显示全部。":"当前窗口没有行为信号。","empty"));
 for(const item of paths.slice(page*pageSize,(page+1)*pageSize)){
  const wrap=node("article",undefined,"chain");
  const header=node("div",undefined,"row"),h=node("h3",data.Groups[item.Kind].Label);
  h.append(node("span",guest(item.Session)));
  const status=state(item);
  header.append(h,node("span",labels[status],"tag "+status));
  const flow=node("div",undefined,"route");
  item.Path.forEach((x,i)=>{
   if(i){
    const arrow=node("i","→");arrow.setAttribute("aria-hidden","true");
    flow.append(arrow);
   }
   const part=node("div",undefined,"node"+(x.Retained?"":" dim"));
   part.append(node("span","第 "+x.Step+" 步"),node("b",x.Label));
   if(!x.Retained)part.append(node("span","事件已覆盖"));
   flow.append(part);
  });
  wrap.append(header,flow);box.append(wrap);
 }
 put("stats",(kind<0?"全部类型":data.Groups[kind].Label)+"　·　"+paths.length+" 条　·　按触发顺序排列");
 el("pager").hidden=pages===1;
 el("prev").disabled=page===0;el("next").disabled=page===pages-1;
 put("position",(page+1)+" / "+pages);
}
function reset(){
 if(!data)return;
 kind=-1;page=0;el("status").value="all";el("session").value="0";
 renderGroups();renderPaths();
}
function reviewCounts(x){
 const box=el("actions");
 box.replaceChildren();
 put("retained","窗口内 "+format(x.Reviews)+" 笔新登记　·　"+format(x.Replays)+" 次重放");
 const categories=[
  ["核齐通过",x.AcceptedClear],["未齐通过",x.AcceptedPending],
  ["未齐派单",x.IssuedPending],["核齐后派单",x.IssuedClear],
  ["受限停派",x.Stopped],["无清点数据",x.NoCounts]
 ];
 for(const [name,n] of categories){
  const item=node("div");
  item.append(node("span",name),node("b",format(n)));
  box.append(item);
 }
}
function load(raw,demo){
 if(!ready)return;
 const o=JSON.parse(globalThis.readEvidence(raw));
 if(o.Error){problem(o.Error);return;}
 data=o;
 el("error").hidden=true;
 el("mode").hidden=el("board").hidden=false;
 el("preview").disabled=el("save").disabled=false;
 el("preview").setAttribute("aria-expanded","false");
 put("preview","预览简报");
 put("mode",demo===1?"模拟 16 条窗口":demo===0?"内置示例":data.Trial?"导入的离线体验":data.Demo?"导入的演示快照":"导入的本机快照");
 put("sessions",format(data.Sessions));
 put("operations",format(data.Steps)+" 步 · "+format(data.Reviews)+" 笔登记");
 put("events",format(data.Events));put("dropped","已覆盖 "+format(data.DroppedEvents)+" 条事件");
 put("signals",format(data.Findings.length));put("flagged","涉及 "+format(data.Distinct)+" 个会话");
 put("full",format(data.Complete));put("limited","部分覆盖 "+data.Partial+" · 仅摘要 "+data.Missing);
 const gaps=Boolean(data.DroppedEvents||data.DroppedSignals);
 el("coverage").classList.toggle("warn",gaps);
 put("coverage",gaps?"窗口有覆盖。已移出 "+format(data.DroppedEvents)+" 条事件、"+format(data.DroppedSignals)+" 条信号。虚线步骤仅有信号摘要。":"事件和信号窗口均未发生覆盖。保留的信号已逐项核对。");
 put("counts",(data.Trial?"本次体验累计 ":"进程累计 ")+format(data.Checks)+" 次资料回查、"+format(data.Loops)+" 次写入闭环。保留事件里有 "+format(data.PendingAccepts)+" 次未齐通过。");
 reviewCounts(data.Decisions);
 el("session").replaceChildren();
 const sessions=Array.from(new Set(data.Findings.map(x=>x.Session))).sort((a,b)=>a-b);
 for(const i of [0,...sessions]){
  const item=node("option",i?guest(i):"全部会话");
  item.value=String(i);
  el("session").append(item);
 }
 put("summary",data.Summary);el("summary").hidden=true;
 reset();
}
function sample(which=0){
 generation++;
 load(utf8(decode(templates[which])),which);
}
el("settlement").ontoggle=()=>{el("settlement").querySelector(".expand").textContent=el("settlement").open?"收起分项":"查看分项";};
el("reset").onclick=()=>sample();
el("short").onclick=()=>sample(1);
el("clear").onclick=reset;
el("session").onchange=el("status").onchange=()=>{page=0;renderPaths();};
for(const [id,n] of [["prev",-1],["next",1]]){
 el(id).onclick=()=>{page+=n;renderPaths();el("stats").scrollIntoView({block:"center"});};
}
el("preview").onclick=()=>{
 if(!data)return;
 const show=el("summary").hidden;
 el("summary").hidden=!show;
 el("preview").setAttribute("aria-expanded",String(show));put("preview",show?"收起简报":"预览简报");
};
el("save").onclick=()=>{
 if(!data)return;
 const url=URL.createObjectURL(new Blob([data.Summary],{type:"text/markdown;charset=UTF-8"}));
 const a=node("a");a.href=url;a.download="ouroboros-summary.md";
 document.body.append(a);a.click();a.remove();
 setTimeout(()=>URL.revokeObjectURL(url),5000);
};
el("open").onclick=()=>el("file").click();
el("file").onchange=async()=>{
 const file=el("file").files[0];el("file").value="";
 if(!file)return;
 const token=++generation;
 if(file.size>12*1024*1024){problem("快照超过 12 MiB。请导入原始观测台导出的文件。");return;}
 try{
  const b=await file.arrayBuffer();
  if(token===generation)load(utf8(b),-1);
 }catch{if(token===generation)problem("无法读取文件。请选择 UTF-8 编码的完整快照。");}
};
async function boot(){
 const stream=new Blob([decode(moduleGzip)]).stream().pipeThrough(new DecompressionStream("gzip"));
 const go=new Go();
 const {instance}=await WebAssembly.instantiate(await new Response(stream).arrayBuffer(),go.importObject);
 go.run(instance).then(()=>{
  ready=false;el("open").disabled=el("short").disabled=el("reset").disabled=true;
  problem("本地校验已停止，请重新打开页面。");put("offline","未就绪");
 });
 if(typeof globalThis.readEvidence!=="function")throw new Error("engine");
 ready=true;sample();
 el("open").disabled=el("short").disabled=el("reset").disabled=false;put("offline","本地校验已就绪");
}
boot().catch(()=>{
 put("offline","无法加载");
 problem("请使用支持 WebAssembly 和 DecompressionStream 的新版浏览器，打开完整的离线复盘文件。");
});
