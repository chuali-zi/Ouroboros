"use strict";
const el=id=>document.getElementById(id);
const put=(id,v)=>el(id).textContent=v;
const node=(tag,text,cls)=>{
 const out=document.createElement(tag);
 if(text!==undefined)out.textContent=text;
 if(cls)out.className=cls;
 return out;
};
const decode=x=>Uint8Array.from(atob(x),c=>c.charCodeAt(0));
const fmt=n=>n.toLocaleString("en-US");
const state={pending:"仍待登记",clear:"核齐通过",early:"未齐通过",round_limit:"轮次用完",write_limit:"登记额用完"};
const guest=i=>data.Trial?"访客 "+(i===1?"A":"B"):"会话 "+String(i).padStart(2,"0");
const pageSize=6;
let data=null,selected=null,ready=false,generation=0,page=0,rows=[];
function problem(text){
 data=selected=null;
 rows=[];
 el("content").hidden=el("summary").hidden=true;
 el("save").disabled=el("preview").disabled=true;
 put("summary","");put("error",text);el("error").hidden=false;
 el("more").hidden=true;
 for(const id of ["reset","short","deep"])el(id).setAttribute("aria-pressed","false");
}
function chart(c){
 const box=el("plot"),n=c.Steps.length-1;
 box.replaceChildren();
 el("visual").hidden=!n;
 if(!n || el("content").hidden)return;
 const width=Math.max(190,Math.floor(box.clientWidth));
 const height=width<480?146:164;
 const start=c.Steps[0].Counted,end=c.Steps[n].Counted;
 const low=start===end?Math.max(0,start-1):start, high=Math.max(low+1,end);
 const x=i=>28+(width-58)*i/n,y=v=>height-30-(v-low)*(height-57)/(high-low);
 const root=document.createElementNS("http://www.w3.org/2000/svg","svg");
 const draw=(tag,attrs,text)=>{
  const p=document.createElementNS(root.namespaceURI,tag);
  for(const [k,v] of Object.entries(attrs))p.setAttribute(k,v);
  if(text!==undefined)p.textContent=text;
  root.append(p);
  return p;
 };
 root.setAttribute("role","img");
 root.setAttribute("aria-label","已核份数从 "+start+" 变为 "+end+"，每轮详见下表。");
 root.setAttribute("viewBox","0 0 "+width+" "+height);
 root.setAttribute("preserveAspectRatio","none");
 const every=Math.ceil(n/Math.max(1,Math.floor((width-40)/70)));
 for(const v of new Set([low,high])){
  draw("line",{x1:14,x2:width-9,y1:y(v),y2:y(v),stroke:"#c4d8cd","stroke-dasharray":"3 4"});
 }
 const points=c.Steps.map((s,i)=>x(i)+","+y(s.Counted));
 draw("polyline",{points:points.join(" "),fill:"none",stroke:"#16775e","stroke-width":2.5});
 const radius=Math.max(1.4,Math.min(5,(width-58)/n*.32));
 c.Steps.forEach((s,i)=>{
  const left=x(i),top=y(s.Counted);
  const dot=draw("circle",{cx:left,cy:top,r:radius,fill:s.Opened?"#0c755e":"#fff",stroke:"#0c755e","stroke-width":radius<3?1:2});
  const title=document.createElementNS(root.namespaceURI,"title");
  const label=i?"第 "+i+" 轮":"原单";
  title.textContent=label+" · 已核 "+s.Counted+" 份 · "+(s.Opened?"打开过详情":"未记录打开");
  dot.append(title);
  if(i===0 || i===n || i%every===0 && n-i>=every*.75){
   draw("text",{x:left,y:height-6,"text-anchor":"middle"},i?"第"+i+"轮":"原单");
   draw("text",{x:left,y:top-12,"text-anchor":"middle","font-weight":"bold",fill:"#095c49"},s.Counted);
  }
 });
 box.append(root);
 if(n>6){
  root.classList.add("scrubbable");
  const marker=draw("line",{id:"cursor",y1:8,y2:height-27,stroke:"#bf6924","stroke-width":1.8,"stroke-dasharray":"3 3"});
  root.onclick=e=>{
   const bx=root.getBoundingClientRect();
   const value=width*(e.clientX-bx.left)/bx.width;
   selectRound(Math.round((value-28)*n/(width-58)));
  };
  marker.dataset.w=width;
  selectRound(Number(el("round").value));
 }
}
function selectRound(round){
 if(!selected||el("scrub").hidden)return;
 const slider=el("round"),n=selected.Steps.length-1;
 const i=Math.max(0,Math.min(n,round));
 slider.value=String(i);
 el("earlier").disabled=!i;
 el("later").disabled=i===n;
 const row=selected.Steps[i],name=i?"第 "+i+" 轮":"原单";
 slider.setAttribute("aria-valuetext",name+"，已核 "+row.Counted+" 份");
 put("which",name+"　"+row.Ticket);
 put("gain","已核 "+row.Counted+" / "+selected.Listed+" 份"+(i?"　增加 "+row.Gained+" 份":""));
 const issued=i?"第 "+row.Issued+" 步派出":"初始记录";
 const open=row.Opened?"第 "+row.Opened+" 步打开":"未记录打开";
 const review=row.Reviewed?"第 "+row.Reviewed+" 步登记":"未登记";
 put("evidence",[issued,open,review].join("　·　"));
 for(const [j,tr] of Array.from(el("steps").children).entries())tr.classList.toggle("chosen",j===i);
 const marker=el("cursor");
 if(marker){
  const pos=28+(Number(marker.dataset.w)-58)*i/n;
  marker.setAttribute("x1",pos);
  marker.setAttribute("x2",pos);
 }
}
function detail(c){
 selected=c;
 el("picked").hidden=!c;
 el("empty").hidden=!!c;
 if(!c){
  put("empty",data.Chains.length?"没有符合筛选条件的原单。":"没有可从第 1 步核对的已登记原单。");
  el("plot").replaceChildren();el("steps").replaceChildren();
  return;
 }
 const a=c.Steps,last=a[a.length-1],child=a.slice(1);
 const changed=child.filter(x=>x.Gained>0).length;
 put("title",a[0].Ticket+" · "+guest(c.Session));
 put("state",state[c.State]);el("state").className="badge "+c.State;
 const story=el("story");
 story.replaceChildren("应核 "+c.Listed+" 份，已核 ",node("b",a[0].Counted+" → "+last.Counted)," 份。");
 if(child.length){
  story.append("共派出 "+child.length+" 张复测单，其中 ",node("b",changed+" 张"),"有增量。");
 }else{story.append("没有派出复测单。");}
 const table=el("steps");table.replaceChildren();
 let late=false,replays=0;
 a.forEach((s,i)=>{
  const tr=node("tr"),label=node("td",i?"第 "+i+" 轮":"原单");
  label.append(node("code",s.Ticket));
  const after=s.Reviewed>0 && s.Opened>s.Reviewed;
  tr.append(label,node("td",s.Issued||"—"),node("td",s.Opened||"—",after?"late":""),node("td",s.Reviewed||"—"),node("td",s.Counted+" / "+c.Listed),node("td",s.Gained?"+"+s.Gained:i?"0":"—",s.Gained?"gain":""));
  late=late||after;
  replays+=s.Replays;
  table.append(tr);
 });
 el("scrub").hidden=child.length<=6;
 el("round").max=String(child.length);
 el("round").value=String(child.length);
 chart(c);
 const notes=[];
 if(late)notes.push("棕色步骤表示登记之后才首次打开详情。");
 if(replays)notes.push("同一原单下另有 "+replays+" 次提交重放，未增加登记数。");
 if(c.State==="pending")notes.push("快照时最后一张复测单仍待登记，无法推断访客是否已离开。");
 if(c.State==="early")notes.push("登记结果为通过，仍有 "+(c.Listed-last.Counted)+" 份待核。");
 if(c.State.endsWith("_limit"))notes.push("系统因达到上限停止派单，保留待核对结论。");
 if(child.length>changed)notes.push("清点核齐后，继续复测不会增加已核份数。");
 put("note",notes.join(""));el("note").hidden=!notes.length;
}
function display(){
 const total=Math.ceil(rows.length/pageSize);
 const list=el("chains");list.replaceChildren();
 const group=rows.slice(page*pageSize,(page+1)*pageSize);
 put("count","匹配 "+rows.length+" / "+data.Chains.length+" 张，按派单数排序");
 for(const c of group){
  const a=c.Steps;
  const b=node("button"),line=node("span",undefined,"row");
  line.append(node("span",a[0].Ticket,"id"),node("span",state[c.State],"badge "+c.State));
  b.append(line,node("small",guest(c.Session)+"　"+(a.length-1)+" 轮 · 已核 "+a[a.length-1].Counted+" / "+c.Listed));
  b.setAttribute("aria-pressed",String(c===group[0]));
  b.onclick=()=>{
   for(const other of list.children)other.setAttribute("aria-pressed",String(other===b));
   detail(c);
   if(window.matchMedia("(max-width: 865px)").matches)el("title").focus();
  };
  list.append(b);
 }
 detail(group[0]);
 el("pager").hidden=total<=1;
 el("prev").disabled=page<=0;
 el("next").disabled=page+1>=total;
 put("position",page+1+" / "+total);
}
function filter(){
 if(!data)return;
 const status=el("status").value,who=Number(el("session").value);
 rows=data.Chains.filter(c=>(status==="all" || c.State===status) && (!who || c.Session===who));
 rows.sort((a,b)=>b.Steps.length-a.Steps.length);
 page=0;display();
}
function reset(){el("status").value="all";el("session").value="0";filter();}
function load(bytes,rules=null,example=-1){
 try{
  const r=JSON.parse(rules===null?readCycles(bytes):readCycles(bytes,rules));
  if(r.Error){problem(r.Error);return;}
  data=r;
  el("error").hidden=true;
  el("content").hidden=el("save").disabled=el("preview").disabled=false;
  el("summary").hidden=true;
  el("preview").setAttribute("aria-expanded","false");put("preview","预览简报");
  el("reset").setAttribute("aria-pressed",String(example===0));
  el("short").setAttribute("aria-pressed",String(example===1));
  const deep=example>=2;
  el("deep").setAttribute("aria-pressed",String(deep));
  el("more").hidden=!deep;
  for(const [i,id] of ["finish","normal","endcap"].entries())el(id).setAttribute("aria-pressed",String(i+2===example));
  if(deep){
   const endings=[
    "扩展额度为 256 步、65 笔登记。第 64 轮补齐最后 1 份，随后登记通过。",
    "默认额度为 128 步、24 笔登记。第 24 笔只保留复测结论，没有派出第 24 张单。还差 41 份。",
    "扩展额度为 256 步、65 笔登记。核齐后仍申请复测，已达 64 轮上限。保留待核对结论，没有新单。"
   ];
   put("ending","这是预先执行的合成示例，所有操作由固定程序完成。"+endings[example-2]);
  }
  const source=r.Demo?"演示样例":r.Trial?"离线体验":"本机观测";
  put("source",source+" · "+(deep?"5 / 69 份起步":example===1?"模拟早期记录被覆盖":example===0?"完整记录":"导入快照"));
  put("scope","累计 "+fmt(r.Sessions)+" 个会话，已核对 "+fmt(r.Complete)+" 个 · 新登记 "+fmt(r.Reviews)+" 次");
  const missing=r.Sessions-r.Partial-r.Complete;
  el("coverage").hidden=!r.Dropped && !r.Partial && !missing;
  put("coverage","有 "+fmt(r.Dropped)+" 条早期事件被覆盖。"+fmt(r.Partial)+" 个会话缺少开头，"+fmt(missing)+" 个没有保留请求，均未计入下方结果。累计派单 "+fmt(r.TotalIssued)+" 张，本页可核对 "+fmt(r.Issued)+" 张。");
  for(const id of ["Issued","Opened","Reviewed","Changed"])put(id.toLowerCase(),fmt(r[id])+" 张");
  put("roots","涉及 "+fmt(r.Chains.length)+" 张已登记原单");
  put("replays","另有 "+fmt(r.Replays)+" 次提交重放");
  put("increase","按规则增加 "+fmt(r.Increase)+" 份");
  const mix=el("mix");mix.replaceChildren();
  for(const [label,n] of [["打开且登记",r.Both],["仅打开",r.Opened-r.Both],["仅登记",r.Reviewed-r.Both],["均未记录",r.Issued-r.Opened-r.Reviewed+r.Both]]){
   const item=node("span",label);item.append(node("b",fmt(n)));mix.append(item);
  }
  put("overlap",r.Changed?"有增量的 "+r.Changed+" 张中，"+r.ChangedOpened+" 张打开过详情":"没有可核对的增量");
  el("session").replaceChildren();
  const guests=[...new Set(r.Chains.map(c=>c.Session))].sort((a,b)=>a-b);
  for(const i of [0,...guests]){
   const option=node("option",i?guest(i):"全部会话");option.value=i;el("session").append(option);
  }
  put("summary",r.Summary);
  clearFiles();reset();
 }catch{problem("核验失败。请重新打开页面，选择未经改动的快照和对应的场景文件。");}
}
function clearFiles(){
 el("file").value=el("rules").value=el("snapshot").value="";
 el("setup").hidden=true;el("apply").disabled=true;
}
function sample(n){generation++;load(decode(templates[n]),n>=2?decode(templates[5]):null,n);}
async function read(file,rules){
 if(!file)return;
 const token=++generation;
 if(file.size>12*1024*1024){problem("快照超过 12 MiB。");return;}
 if(rules && rules.size>32*1024){problem("场景文件超过 32 KiB。");return;}
 try{
  const bytes=new Uint8Array(await file.arrayBuffer());
  const scenario=rules?new Uint8Array(await rules.arrayBuffer()):null;
  if(token===generation)load(bytes,scenario);
 }catch{if(token===generation)problem("无法打开文件。请选择本机的 JSON 文件。");}
}
el("open").onclick=()=>el("file").click();
el("file").onchange=()=>{const f=el("file").files[0];el("file").value="";read(f);};
el("custom").onclick=()=>{generation++;el("setup").hidden=false;el("rules").focus();};
el("close").onclick=()=>{generation++;clearFiles();el("custom").focus();};
el("rules").onchange=el("snapshot").onchange=()=>{
 generation++;el("apply").disabled=!ready || !el("rules").files.length || !el("snapshot").files.length;
};
el("apply").onclick=()=>read(el("snapshot").files[0],el("rules").files[0]);
el("reset").onclick=()=>sample(0);
el("short").onclick=()=>sample(1);
el("deep").onclick=el("finish").onclick=()=>sample(2);
el("normal").onclick=()=>sample(3);
el("endcap").onclick=()=>sample(4);
el("round").oninput=e=>selectRound(Number(e.target.value));
el("earlier").onclick=()=>selectRound(Number(el("round").value)-1);
el("later").onclick=()=>selectRound(Number(el("round").value)+1);
el("clear").onclick=reset;
el("session").onchange=el("status").onchange=filter;
el("prev").onclick=()=>{if(page>0){page--;display();}};
el("next").onclick=()=>{if((page+1)*pageSize<rows.length){page++;display();}};
el("preview").onclick=()=>{
 const show=el("summary").hidden;
 el("summary").hidden=!show;
 el("preview").setAttribute("aria-expanded",String(show));put("preview",show?"收起简报":"预览简报");
};
el("save").onclick=()=>{
 if(!data)return;
 const url=URL.createObjectURL(new Blob([data.Summary],{type:"text/markdown;charset=utf-8"}));
 const link=node("a");link.href=url;link.download="ouroboros-cycles.md";
 document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),5000);
};
if("ResizeObserver" in globalThis){
 let width=-1;
 new ResizeObserver(()=>{
  const w=el("detail").clientWidth;
  if(w!==width && selected){width=w;chart(selected);}
 }).observe(el("detail"));
}else{
 addEventListener("resize",()=>{if(selected)chart(selected);});
}
async function boot(){
 const stream=new Blob([decode(moduleGzip)]).stream().pipeThrough(new DecompressionStream("gzip"));
 const go=new Go();
 const {instance}=await WebAssembly.instantiate(await new Response(stream).arrayBuffer(),go.importObject);
 go.run(instance).then(()=>{
  ready=false;
  for(const id of ["open","short","reset","deep","finish","normal","endcap","custom","apply"])el(id).disabled=true;
  problem("本地校验已停止，请重新打开页面。");put("offline","未就绪");
 });
 if(typeof globalThis.readCycles!=="function")throw new Error("engine");
 ready=true;sample(location.hash==="#deep"?2:0);
 for(const id of ["open","short","reset","deep","finish","normal","endcap","custom"])el(id).disabled=false;
 put("offline","本地校验已就绪");
}
boot().catch(()=>{
 put("offline","无法加载");
 problem("请使用支持 WebAssembly 和 DecompressionStream 的新版浏览器，打开完整的循环核验文件。");
});
