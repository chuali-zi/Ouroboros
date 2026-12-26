"use strict";
const el=id=>document.getElementById(id);
const all=selector=>Array.from(document.querySelectorAll(selector));
const put=(id,value)=>{el(id).textContent=value;};
const set=(id,value)=>{el(id).value=value;};
const decode=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const utf8=b=>new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(b);
const textSize=s=>new TextEncoder().encode(s).length;
const maxBytes=32768;
let ready=false, raw="", profile=null, preview=null, start=null, backup=null;
let history="", section="general", switches={}, previousImport=0;
const textFields=["title","site","version"];
const defaults=()=>({
 trail:{depth:8,stations:["收件岗","质检岗","资料岗"]},
 followup:{rounds:3,checks:[{label:"复核交接记录",note:"对照原单清点本轮交接的附件。"}]},
 inventory:{max_pending:4,per_check:2}
});
function node(tag,value,cls){
 const n=document.createElement(tag);
 if(value!==undefined)n.textContent=value;
 if(cls)n.className=cls;
 return n;
}
function action(text,callback){
 const b=node("button",text,"link");
 b.addEventListener("click",callback);
 return b;
}
function message(text,ok=false,undo=false){
 const box=el("message");
 box.replaceChildren();
 box.classList.toggle("success",ok);
 box.hidden=!text;
 if(text)box.append(document.createTextNode(text));
 if(undo&&backup)box.append("　",action("撤销切换",()=>{
  const prev=backup;backup=null;
  load(prev.start,false);
  el("readonly").checked=prev.readOnly;
  set("index",prev.index);
  raw=prev.raw;history="";
  if(update(true)){
   profile=JSON.parse(raw);
   fill();
   tab(prev.section);
  }else{set("json",raw);tab("source");}
 }));
}
function explain(reason){
 const hints=[
  ["inventory requires","附件核对需要配对资料与复测。每轮补核至少 1 份，不能超过最大待核份数，后者最多 64 份。"],
  ["followup requires","请输入 1 到 64 轮复测，以及 1 到 12 个检查项。"],
  ["followup check","检查项标题不能重复或为空。标题最多 48 字，说明最多 120 字。"],
  ["expected 2..12 stages","需要 2 到 12 个环节，环节数乘以流程轮数不能超过 512。"],
  ["invalid or duplicate line","设备名称不能重复、为空或超过 32 字。请检查首尾空格和空行。"],
  ["equipment lines","请输入 1 到 64 个设备名称，每行一个。"],
  ["version, title","检查场景版本、工作台名称、所属站点和种子。种子应为 1 至 4294967295 的整数。"],
  ["trail requires","资料深度应为 2 到 64 站，交接岗位数应为 2 到 12 个。"],
  ["duplicate station","岗位名称不能重复、为空或超过 24 字。"],
  ["needs a unique","每个环节需有唯一名称、非空说明和两项不同的复核内容。"],
  ["invalid check","检查内容应为 1 至 48 字，首尾不能有空格。"],
  ["32 KiB","文件过大，最多 32 KiB。"]
 ];
 const match=hints.find(([key])=>reason.includes(key));
 return (match?match[1]:"规则未通过产品校验。检查字段名称、数据类型和 JSON 格式。")+"\n"+reason.slice(0,220);
}
function suspend(reason){
 preview=null;history="";
 el("valid").hidden=true;
 el("invalid").hidden=false;
 put("invalid",reason?"请先修正规则。旧的试走结果已清空。":"等待有效配置");
 put("validate","需要修正");
 el("validate").classList.add("error");
 put("finger","");
 ["batches","tickets","docs","limit"].forEach(k=>put(k,"—"));
 el("download").disabled=el("pretty").disabled=el("copy").disabled=true;
 put("cmd","等待有效配置");put("modeNote","");
 message(reason);
 return false;
}
function runScene(){
 return JSON.parse(globalThis.previewScene(raw,Number(el("index").value)||1,Number(el("station").value)||1,history,el("readonly").checked));
}
function update(locate=false){
 if(!ready)return false;
 const size=textSize(raw);
 put("filesize",size.toLocaleString("en-US")+" / 32,768 B");
 if(size>maxBytes)return suspend("文件过大，最多 32 KiB。");
 try{
  let result=runScene();
  if(result.Error)return suspend(explain(result.Error));
  if(locate&&result.Steps[0].Inventory){
   set("station",result.Steps[0].Inventory.hop);
   result=runScene();
   if(result.Error)return suspend(explain(result.Error));
  }
  preview=result;
  render();
  message("");
  return true;
 }catch(e){return suspend("本地试走失败。请检查配置或重新载入页面。");}
}
function commands(){
 if(!preview)return;
 const program=el("os").value==="windows"?".\\ouroboros.exe":"./ouroboros";
 const ro=el("readonly").checked;
 const args=" -scenario scenario.json"+(ro?" -writes 0":"");
 put("cmd",program+" check"+args+"\n"+program+" serve"+args);
 put("modeNote",ro?"只读由启动参数 -writes 0 生效，JSON 文件不保存写入权限。":"默认只在本机回环地址运行。请勿使用真实业务数据。");
}
function render(){
 const r=preview;
 el("download").disabled=el("pretty").disabled=el("copy").disabled=false;
 el("valid").hidden=false;el("invalid").hidden=true;
 put("validate","已校验");el("validate").classList.remove("error");
 put("finger",r.Digest);
 for(const [key,value] of Object.entries({batches:r.Batches,tickets:r.Tickets,docs:r.Documents,limit:r.Rounds?r.Rounds+" 轮":"关闭"})){
  put(key,typeof value==="number"?value.toLocaleString("en-US"):value);
 }
 set("index",r.Index);el("index").max=r.Tickets;
 put("cyclesHint","按当前规则产生 "+r.Batches+" 个批次，主清单共 "+r.Pages+" 页。");
 const initial=r.Steps[0].Item;
 put("phase",initial.stage+"　·　第 "+initial.cycle+" 轮");
 put("item",initial.label);
 put("context",initial.asset+"　·　"+initial.batch);
 const journal=el("history");
 journal.replaceChildren();
 r.Steps.forEach((step,i)=>{
  const line=node("div",undefined,"step");
  const title=node("div"),meta=node("b");
  line.append(node("i"),title,meta);
  title.append(node("strong",step.Item.id));
  if(i)title.append(node("small","第 "+i+" 次 · "+step.Item.label));
  const rec=step.Receipt;
  title.append(node("small",rec?(rec.decision==="accepted"?"通过":"复测")+" · "+rec.id:r.Active?"待登记":"只读"));
  const x=step.Inventory;
  if(x){
   meta.append(node("span",x.counted+" / "+x.listed,"count"),node("small",x.pending?"待核 "+x.pending+" 份":"全部核齐",x.pending?"balance":"clear"));
  }
  journal.append(line);
 });
 el("decision").hidden=!r.Active;
 journal.scrollTop=journal.scrollHeight;
 const f=r.Forecast;
 el("forecast").hidden=!f;
 if(f){
  el("forecast").classList.toggle("warn",Boolean(f.Residual));
  put("forecast",!f.Needed?"附件已核齐。可登记通过并结束本项。":f.Residual?
   "最多再派 "+f.Available+" 轮。按本规则仍有 "+f.Residual+" 份无法核齐。":
   "按本规则，再复测 "+f.Needed+" 轮可核齐附件。");
 }
 const last=r.Steps.at(-1),ack=last.Receipt;
 let note="",warn=false;
 if(el("readonly").checked)note="只读试走。可以查看资料，不会登记任何复核。";
 else if(ack){
  if(ack.decision==="accepted"){
   warn=Boolean(last.Inventory?.pending);
   note=warn?"已登记通过，仍有 "+last.Inventory.pending+" 份附件待核。":ack.round?"复测通过，最新结果已回填至原单。":"已通过，本项结束。";
  }else{
   warn=true;
   note={round_limit:"已到复测上限。保留待核结论，停止派单。",write_limit:"本次 24 笔写入额度已用完，停止派单。"}[ack.stop]||"已登记复测。本模板没有开启复测派单。";
  }
 }
 put("end",note);el("end").hidden=!note;el("end").classList.toggle("warn",warn);
 el("reset").disabled=history.length===0;
 el("back").hidden=history.length===0;
 el("sheet").hidden=!r.Sheet;
 if(r.Sheet){
  const x=r.Sheet;
  set("station",r.Station);el("station").max=r.Depth;
  el("basis").hidden=!r.Steps[0].Inventory;
  const lines=["第 "+x.hop+" / "+r.Depth+" 站　"+x.sender+" → "+x.receiver,
   "接收 "+x.before+" 份 ＋ 本站新增 "+x.added+" 份 ＝ 移交 "+x.after+" 份",
   "交接单 "+x.id+" · 复核联 "+r.Peer.id,
   r.Peer.after===x.after?"两联数量相符":"两联有差异"];
  el("reference").replaceChildren(...lines.map(s=>node("p",s)));
 }
 commands();
}
function rawFromForm(){
 history="";
 raw=JSON.stringify(profile,null,2)+"\n";
 set("json",raw);
 update(true);
}
function tab(name){
 if(name!=="source"&&section==="source"){
  if(!preview){el("json").focus();return;}
  profile=JSON.parse(raw);fill();
 }
 section=name;
 all(".editor").forEach(p=>p.hidden=p.id!==name);
 all("[data-panel]").forEach(b=>b.setAttribute("aria-pressed",String(b.dataset.panel===name)));
 if(name==="source")set("json",raw);
}
function textInput(label,value,change,area=false){
 const l=node("label",label);
 const t=node(area?"textarea":"input");
 if(!area)t.type="text";else t.rows=2;
 t.autocomplete="off";t.value=value;
 t.addEventListener("input",()=>{change(t.value);rawFromForm();});
 l.append(t);return l;
}
function collection(name,openIndex){
 const stages=name==="stages";
 const entries=stages?profile.stages:profile.followup.checks;
 const target=el(stages?"stageFields":"checkFields");
 el(stages?"addStage":"addCheck").disabled=entries.length>=12;
 target.replaceChildren();
 entries.forEach((item,i)=>{
  const details=node("details",undefined,"entry"), key=stages?"title":"label";
  const label=node("summary",(i+1)+"　"+item[key]);
  details.append(label);
  details.open=i===openIndex;
  const group=node("div",undefined,"stack");
  group.append(textInput(stages?"环节名称":"检查项标题",item[key],v=>{item[key]=v;label.textContent=(i+1)+"　"+v;}));
  if(stages){
   const checks=node("div",undefined,"duo");
   item.checks.forEach((v,j)=>checks.append(textInput("复核项 "+(j+1),v,a=>item.checks[j]=a)));
   group.append(checks);
  }
  group.append(textInput("说明",item.note,v=>item.note=v,true));
  const row=node("div",undefined,"flex");
  const move=action("上移",()=>{[entries[i],entries[i-1]]=[entries[i-1],entries[i]];collection(name,i-1);rawFromForm();});
  move.disabled=i===0;
  const remove=action("移除",()=>{entries.splice(i,1);collection(name);rawFromForm();});
  remove.disabled=entries.length<=(stages?2:1);remove.classList.add("remove");
  row.append(move,remove);group.append(row);
  details.append(group);target.append(details);
 });
}
function optional(){
 const trail=profile.trail,follow=profile.followup,inv=profile.inventory;
 el("trailEnabled").checked=Boolean(trail);
 el("trailFields").hidden=!trail;
 if(trail){set("depth",trail.depth);set("stations",trail.stations.join("\n"));}
 el("followEnabled").checked=Boolean(follow);
 el("followFields").hidden=!follow;
 if(follow){
  set("rounds",follow.rounds);collection("checks");
  el("inventoryEnabled").disabled=!trail;
  el("inventoryEnabled").checked=Boolean(inv);
  el("inventoryFields").hidden=!inv;
  put("needTrail",trail?"核齐后仍可手动决定是否通过。每轮补核不能超过最大待核份数。":"请先在流程与资料中开启配对资料。");
  if(inv){set("maxPending",inv.max_pending);set("perCheck",inv.per_check);}
 }
}
function fill(){
 switches=defaults();
 textFields.concat("seed","cycles").forEach(k=>set(k,profile[k]));
 set("lines",profile.lines.join("\n"));
 set("json",raw);
 collection("stages");optional();
}
function load(item,undo=true){
 if(undo&&start)backup={start,raw,section,index:el("index").value,readOnly:el("readonly").checked};
 start=item;
 history="";
 raw=item.raw;
 el("readonly").checked=item.readOnly;set("index",item.index);set("station",1);
 all(".preset").forEach(b=>b.setAttribute("aria-pressed",String(Number(b.dataset.preset)===item.which)));
 if(!update(true)){tab("source");return;}
 profile=JSON.parse(raw);fill();tab("general");
 if(undo&&backup)message("已加载 "+profile.title+"。",true,true);
}
function bind(){
 for(const k of textFields.concat("seed","cycles","lines","depth","stations","rounds","maxPending","perCheck")){
  el(k).addEventListener("input",()=>{
   const field=el(k),v=field.type==="number"?field.valueAsNumber:field.value;
   if(k==="depth")profile.trail.depth=v;
   else if(k==="stations")profile.trail.stations=v.split("\n");
   else if(k==="rounds")profile.followup.rounds=v;
   else if(k==="maxPending")profile.inventory.max_pending=v;
   else if(k==="perCheck")profile.inventory.per_check=v;
   else profile[k]=k==="lines"?v.split("\n"):v;
   rawFromForm();
  });
 }
 for(const [key,id] of [["trail","trailEnabled"],["followup","followEnabled"],["inventory","inventoryEnabled"]]){
  el(id).addEventListener("change",()=>{
   const wasCounting=Boolean(profile.inventory);
   if(el(id).checked)profile[key]=switches[key];
   else{
    switches[key]=profile[key];delete profile[key];
    if((key==="trail"||key==="followup")&&profile.inventory){
     switches.inventory=profile.inventory;delete profile.inventory;
    }
   }
   optional();rawFromForm();
   if(wasCounting&&key!=="inventory"&&!el(id).checked&&preview)message("已同步关闭附件核对。重新启用后，可在复测分区手动恢复清点。",true);
  });
 }
 el("addStage").onclick=()=>{
  profile.stages.push({title:"新增环节 "+(profile.stages.length+1),checks:["核对清单","复核交接"],note:"对照交接记录进行复核。"});
  collection("stages",profile.stages.length-1);rawFromForm();
 };
 el("addCheck").onclick=()=>{
  const a=profile.followup.checks;
  a.push({label:"补充核对 "+(a.length+1),note:"复查上轮记录。"});collection("checks",a.length-1);rawFromForm();
 };
 all("[data-panel]").forEach(b=>b.onclick=()=>tab(b.dataset.panel));
 all(".preset").forEach(b=>b.onclick=()=>{
  const i=Number(b.dataset.preset);
  load({which:i,raw:utf8(decode(templates[i])),index:i===0?2:1,readOnly:i===2});
 });
 el("restore").onclick=()=>load(start);
 el("json").oninput=()=>{
  history="";raw=el("json").value;
  if(update(true))profile=JSON.parse(raw);
 };
 el("pretty").onclick=()=>{if(preview){profile=JSON.parse(raw);rawFromForm();}};
 el("readonly").onchange=()=>{history="";update(true);};
 el("index").onchange=()=>{history="";update(true);};
 el("station").onchange=()=>update();
 el("basis").onclick=()=>update(true);
 el("back").onclick=()=>{history=history.slice(0,-1);update();};
 el("reset").onclick=()=>{history="";update();};
 for(const [id,letter] of [["recheck","r"],["accept","a"]]){
  el(id).onclick=()=>{if(!preview?.Active)return;history+=letter;update();};
 }
 el("help").onclick=()=>{el("guide").focus();el("guide").scrollIntoView({block:"center"});};
 el("os").onchange=commands;
 el("download").onclick=()=>{
  if(!preview)return;
  const url=URL.createObjectURL(new Blob([raw],{type:"application/json"}));
  const a=node("a");a.href=url;a.download="scenario.json";document.body.append(a);a.click();a.remove();
  setTimeout(()=>URL.revokeObjectURL(url),5000);
  message("已发起配置下载。若文件名自动附加序号，请将命令中的文件名改成实际名称。",true);
 };
 el("copy").onclick=async()=>{
  if(!preview)return;
  try{await navigator.clipboard.writeText(el("cmd").textContent);put("copy","已复制");}
  catch(e){
   const range=document.createRange();range.selectNodeContents(el("cmd"));
   const selection=globalThis.getSelection();selection.removeAllRanges();selection.addRange(range);put("copy","已选中，请手动复制");
  }
  setTimeout(()=>put("copy","复制命令"),3000);
 };
 el("import").onclick=()=>el("file").click();
 el("file").onchange=async()=>{
  const file=el("file").files[0];el("file").value="";
  if(!file)return;
  const token=++previousImport;
  if(file.size>maxBytes){message("导入失败。文件大于 32 KiB，现有配置未更改。");return;}
  try{
   const data=utf8(await file.arrayBuffer());
   if(token!==previousImport)return;
   const x=JSON.parse(globalThis.previewScene(data,1,1,"",false));
   if(x.Error){message("导入失败，现有配置未更改。"+explain(x.Error));return;}
   load({which:-1,raw:data,index:1,readOnly:true});
   if(preview)message("已导入 "+profile.title+"。导入的配置先以只读模式试走，需登记时可取消勾选。",true,true);
  }catch(e){message("导入失败。请使用 UTF-8 编码的有效 JSON。");}
 };
}
async function boot(){
 if(typeof WebAssembly==="undefined"||typeof DecompressionStream==="undefined")throw new Error("unsupported");
 const gzip=new Blob([decode(moduleGzip)]).stream().pipeThrough(new DecompressionStream("gzip"));
 const go=new Go();
 const binary=await new Response(gzip).arrayBuffer();
 const {instance}=await WebAssembly.instantiate(binary,go.importObject);
 go.run(instance).then(()=>{ready=false;suspend("本地规则引擎已停止，请重新载入页面。");});
 if(typeof globalThis.previewScene!=="function")throw new Error("missing engine");
 ready=true;
 bind();
 el("form").disabled=el("restore").disabled=el("import").disabled=false;
 all(".preset").forEach(b=>b.disabled=false);
 if(/Win/i.test(navigator.platform))set("os","windows");
 load({which:0,raw:utf8(decode(templates[0])),index:2,readOnly:false},false);
 put("startup","本地引擎就绪");
}
boot().catch(()=>{
 put("startup","无法加载");
 el("startupError").hidden=false;
 put("startupError","本机引擎未能启动。请使用支持 WebAssembly 与 DecompressionStream 的新版浏览器，打开完整的离线文件。");
});
