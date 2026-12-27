"use strict";
const decode=x=>Uint8Array.from(atob(x),c=>c.charCodeAt(0));
const el=id=>document.getElementById(id);
const put=(id,v)=>el(id).textContent=v;
const fmt=n=>n.toLocaleString("en-US");
const node=(tag,text,cls)=>{
 const n=document.createElement(tag);
 if(text!==undefined)n.textContent=text;
 if(cls)n.className=cls;
 return n;
};
const unavailable="无法运行本地试算。请使用支持 WebAssembly 和 DecompressionStream 的浏览器，或从源码使用命令行。";
const keys=["rounds","roots","steps","writes","bytes"];
let timer=0,ready=false,source=null,current=null,gen=0,sourceIsDemo=true;
function stop(){
 clearTimeout(timer);
 if(ready)planClear();
 el("cancel").hidden=el("busy").hidden=true;el("run").disabled=!source || !ready;
}
function reset(text){
 stop();
 current=null;
 el("output").hidden=el("save").disabled=el("csv").disabled=true;
 el("placeholder").hidden=false;
 put("placeholder",text);
 put("error","");el("error").hidden=true;
}
function warn(msg){
 reset("当前没有可导出的结果。");
 put("error",msg);el("error").hidden=false;
 put("offline","等待重新试算");
}
function pick(x,btn){
 for(const b of el("rows").children)b.setAttribute("aria-pressed",String(b===btn));
 const panel=el("picked");
 const label=node("h3","每轮补 "+x.Per+" 份 · "+(x.Per===current.Original?"输入配置":"候选配置"));
 const detail=node("div",undefined,"detail");
 for(const [name,n] of [["峰值步数",x.MaxSteps],["峰值正文字节",x.MaxBytes],["总正文字节",x.TotalBytes],["有进展轮数",x.Changed]]){
  const d=node("div");d.append(node("span",name),node("b",fmt(n)));detail.append(d);
 }
 const halted=x.Steps+x.Bytes+x.Rounds+x.Writes;
 let notes=halted?"有 "+halted+" 张没有核齐读回。":"全部 "+x.Finished+" 张原单均可核齐读回。";
 for(const [kind,n] of [["轮次",x.Rounds],["登记",x.Writes],["步数",x.Steps],["字节",x.Bytes]]){
  if(n)notes+=kind+"到限 "+n+" 张。";
 }
 notes+="累计有进展轮数只含核齐读回的原单。";
 panel.replaceChildren(label,detail,node("p",notes,"hint"));
}
function show(r,params){
 current=r;stop();
 const [rounds,roots]=params,best=r.Selected;
 const original=r.Rows[r.Original-1];
 put("offline","已在本地核对");
 el("placeholder").hidden=true;el("output").hidden=false;
 el("csv").disabled=false;
 el("save").disabled=!best;
 const top=el("overview");
 top.className=best?"":"unmet";
 top.replaceChildren();
 if(best){
  const title=node("h3","每轮最多补 ");title.append(node("strong",best.Per+" 份")," · "+(best.Per===r.Original?"保留原设置":"满足目标"));
  const desc=node("p",r.Count+" 张都能核齐读回。"+best.Qualified+" 张至少有 "+rounds+" 轮清点增量，共 "+fmt(best.TotalSteps)+" 次请求。");
  if(best.Per!==r.Original && original.Finished===r.Count && original.TotalSteps>best.TotalSteps)desc.append("比原设置少 "+fmt(original.TotalSteps-best.TotalSteps)+" 次。");
  const fingerprint=node("p","下载配置指纹 ");fingerprint.append(node("code",r.Digest));
  top.append(title,desc,fingerprint);
 }else{
  const ok=r.Rows.filter(x=>x.Finished===r.Count);
  const highest=Math.max(0,...ok.map(x=>x.Qualified));
  const prefix="目标为 "+roots+" 张原单各有至少 "+rounds+" 轮清点增量。";
  let info=ok.length?"能全部核齐读回的方案中，最多有 "+highest+" 张达标。":"当前预算和复测上限下，没有方案能让全部原单核齐读回。";
  if(roots>r.Count)info="场景只有 "+r.Count+" 张原单。";
  else if(rounds>r.Limit)info="本场景最多允许 "+r.Limit+" 轮复测。";
  top.append(node("h3","没有同时满足条件的方案"),node("p",prefix+info));
 }
 put("source",(sourceIsDemo?"仪表复核":"导入场景")+" · "+r.Source);
 put("profile",r.Count+" 张原单 · 复测上限 "+r.Limit+" 轮 · 原设置 "+r.Original+" 份");
 const list=el("rows");list.replaceChildren();
 let chosen;
 for(const x of r.Rows){
  const b=node("button",undefined,"grid");
  const per=node("span",x.Per+" 份","amount");
  if(x.Per===r.Original)per.append(node("em","原值"));
  const qualified=node("span",undefined,"bar");
  const bar=node("progress");bar.max=r.Count;bar.value=x.Qualified;bar.setAttribute("aria-hidden","true");
  qualified.append(bar,node("b",x.Qualified));
  const selected=best && x.Per===best.Per;
  const state=selected?"选用":x.Finished<r.Count?"未办完":x.Qualified<roots?"未达标":"可选";
  b.append(per,node("span",x.Finished+" / "+r.Count),qualified,node("span",fmt(x.TotalSteps)),node("span",state,selected?"best":state==="可选"?"":"weak"));
  b.setAttribute("aria-label","每轮 "+x.Per+" 份，核齐读回 "+x.Finished+" 张，达标 "+x.Qualified+" 张，总请求 "+x.TotalSteps+" 次，"+state);
  b.onclick=()=>pick(x,b);list.append(b);
  if(selected || !best && x.Per===r.Original)chosen=[x,b];
 }
 pick(...chosen);
 const b=chosen[1];
 list.scrollTop=Math.max(0,b.offsetTop-list.firstElementChild.offsetTop-list.clientHeight/2+b.offsetHeight/2);
}
function run(){
 if(!source || !ready)return;
 for(const k of keys){
  if(!el(k).checkValidity()){warn("请输入规定范围内的整数。");el(k).reportValidity();return;}
 }
 const params=keys.map(k=>Number(el(k).value));
 if(params[2]<params[3]){warn("登记笔数不能超过请求步数。");return;}
 reset("正在试走。较大的场景可能需要一些时间。");
 put("offline","仅在本机计算");
 put("tick","正在加载 Go 规则引擎");
 el("cancel").hidden=el("busy").hidden=false;el("run").disabled=true;
 el("progress").removeAttribute("value");
 try{
  const start=JSON.parse(planScenario(source,...params));
  if(start.Error){warn(start.Error);return;}
  let batch=4;
  // Keep input and Stop responsive on engines that restrict file workers.
  function tick(){
   try{
    const began=performance.now();
    const result=JSON.parse(planStep(batch));
    if(result.Error){warn(result.Error);return;}
    if(!result.Total){show(result,params);return;}
    el("progress").max=result.Total;el("progress").value=result.Done;
    put("tick","已试走 "+fmt(result.Done)+" / "+fmt(result.Total)+" 条路径");
    const elapsed=performance.now()-began;
    batch=elapsed>35?Math.max(1,Math.floor(batch/2)):elapsed<12?Math.min(32,batch*2):batch;
    timer=setTimeout(tick,0);
   }catch{warn(unavailable);}
  }
  timer=setTimeout(tick,0);
 }catch{warn(unavailable);}
}
function preset(){
 gen++;sourceIsDemo=true;source=decode(templates[0]);
 put("source","内置场景 · 仪表复核");
 keys.forEach((k,i)=>el(k).value=[2,62,18,6,24576][i]);
 run();
}
function edited(){
 reset("参数有变动，点击“试算全部候选”重新核对。");
 put("offline","等待试算");
}
for(const k of keys)el(k).addEventListener("input",edited);
el("open").onclick=()=>el("file").click();
el("file").onchange=async()=>{
 const f=el("file").files[0];el("file").value="";
 if(!f)return;
 const token=++gen;
 source=null;reset("正在读取场景。");
 put("source","本机场景 · 导入文件");
 if(f.size>32*1024){warn("场景文件超过 32 KiB。");return;}
 try{
  const bytes=new Uint8Array(await f.arrayBuffer());
  if(token!==gen)return;
  sourceIsDemo=false;source=bytes;run();
 }catch{if(token===gen)warn("无法读取本机文件。");}
};
el("reset").onclick=preset;
el("run").onclick=run;
el("cancel").onclick=()=>{reset("已停止。没有保存任何试算结果。");put("offline","已停止");};
el("defaults").onclick=()=>{
 el("steps").value=128;el("writes").value=24;el("bytes").value=1048576;edited();
};
function download(name,data,type){
 const link=node("a"),href=URL.createObjectURL(new Blob([data],{type}));
 link.href=href;link.download=name;document.body.append(link);link.click();link.remove();
 setTimeout(()=>URL.revokeObjectURL(href),5000);
}
el("csv").onclick=()=>{if(current)download("ouroboros-plan.csv",current.CSV,"text/csv;charset=utf-8");};
el("save").onclick=()=>{if(current && current.Profile)download("ouroboros-planned.json",decode(current.Profile),"application/json");};
async function boot(){
 for(const k of ["open","reset","run"])el(k).disabled=true;
 const stream=new Blob([decode(moduleGzip)]).stream().pipeThrough(new DecompressionStream("gzip"));
 const go=new Go();
 const {instance}=await WebAssembly.instantiate(await new Response(stream).arrayBuffer(),go.importObject);
 go.run(instance).then(()=>{
  ready=false;
  for(const k of ["open","reset","run"])el(k).disabled=true;
  warn("本地试算已停止。请重新打开页面。");
 });
 if(typeof globalThis.planScenario!=="function")throw new Error("runtime");
 ready=true;el("reset").disabled=el("open").disabled=false;
 preset();
}
boot().catch(()=>warn(unavailable));
