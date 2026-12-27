"use strict";
const byID=id=>document.getElementById(id);
const set=(id,value)=>{byID(id).textContent=value;};
const show=(id,yes)=>{byID(id).hidden=!yes;};
const press=(button,yes)=>button.setAttribute("aria-pressed",String(yes));
const node=(tag,text,className)=>{
  const el=document.createElement(tag);
  if(text!==undefined)el.textContent=text;
  if(className)el.className=className;
  return el;
};
const check=condition=>{if(!condition)throw new Error("inconsistent recorded data");};
const data=JSON.parse(byID("capture").textContent);
const letters="ABC";
const topics=new Map(data.Topics.map(t=>[t.ID,t]));
const name=id=>topics.get(id).Name;
const docs=id=>topics.get(id).Option;
const short={P:"排",T:"运",M:"医",W:"仓",F:"制",X:"缺"};
const shortName={P:"排水",T:"运输",M:"领用",W:"拣配",F:"首件",X:"无线索"};
const cueName=["直称","改写 1","改写 2","无线索"];
const items=data.Questions.map((item,i)=>({...item,id:i+1,stem:item.Body.split("\n")[1],hash:data.Hashes[i]}));
const pairs=[...new Set(items.map(q=>q.Pair))];
const lookup=new Map(items.map(q=>[q.Menu+q.Target+q.Cue,q]));
const get=(menu,target,cue)=>lookup.get(menu+target+cue);
const menus=pair=>[...new Set(items.filter(q=>q.Pair===pair).map(q=>q.Menu))];
const labelMenu=menu=>[...menu].map(id=>short[id]).join("");
const titlePair=pair=>[...pair].map(name).join(" × ");
const directions=document.querySelectorAll("#views button");
const state={mode:"swap",model:0,pair:"PT",filter:"all",selected:0};
let matrix=[],visible=[],config,columns=6;

function observation(q,m=state.model){
  const record=data.Models[m].Choices[q.id-1];
  const letter=record.Letter;
  const role=letter?q.Menu[letters.indexOf(letter)]:"";
  return {...record,role,correct:role===q.Target,gold:letters[q.Menu.indexOf(q.Target)]};
}

function paired(a,b,m=state.model){
  const x=observation(a,m),y=observation(b,m);
  const kind=x.correct?(y.correct?"positive":"left"):(y.correct?"right":"neither");
  return {a,b,x,y,kind};
}

// Replace the other mining document only. In particular T in PTX pairs
// with T in MTX. The same permutation index would put it in the wrong spot.
const mining=items.filter(q=>q.Pair==="PT"&&(q.Cue===1||q.Cue===2));
function replace(q){
  const menu=q.Menu.replace(q.Target==="P"?"T":"P","M");
  return get(menu,q.Target,q.Cue);
}
function primary(m){
  return mining.map(q=>paired(q,replace(q),m));
}
function validate(){
  check(pairs.length===10&&items.length===420&&lookup.size===420&&mining.length===24&&data.Models.length===3);
  for(const model of data.Models)check(model.Choices.length===items.length);
  for(const pair of pairs){
    const orders=menus(pair);
    check(orders.length===6);
    for(const menu of orders){
      for(const role of pair+"X")check(menu.includes(role));
      for(const target of pair)for(let cue=0;cue<3;cue++)check(get(menu,target,cue));
      check(get(menu,"X",3));
    }
  }
  for(const q of mining){
    const b=replace(q);
    check(b&&b.stem===q.stem&&q.Menu.indexOf("X")===b.Menu.indexOf("X"));
    check(q.Menu.indexOf(q.Target)===b.Menu.indexOf(b.Target));
  }
}
function bar(n){
  const ns="http://www.w3.org/2000/svg";
  const svg=document.createElementNS(ns,"svg");
  svg.setAttribute("viewBox","0 0 240 8");
  svg.setAttribute("preserveAspectRatio","none");
  svg.setAttribute("aria-hidden","true");
  for(const width of [240,10*n]){
    const r=document.createElementNS(ns,"rect");
    r.setAttribute("width",String(width));r.setAttribute("height","8");r.setAttribute("rx","3");
    svg.append(r);
  }
  return svg;
}
function reading(text,n){
  const s=node("span",undefined,"reading");
  s.append(text,bar(n),node("b",n+"/24"));
  return s;
}
function models(){
  for(const [i,m] of data.Models.entries()){
    const all=primary(i);
    const left=all.filter(c=>c.x.correct).length,right=all.filter(c=>c.y.correct).length;
    const pp=((left-right)*100/24).toFixed(2);
    const button=node("button");
    button.dataset.model=i;
    const title=node("span",undefined,"model-name");
    title.append(node("b",m.Name),node("small",m.Quant));
    const area=node("span",undefined,"measure");
    const ratios=node("span",undefined,"ratios");
    ratios.append(reading("同矿",left),reading("换后",right));
    const delta=node("span",undefined,"delta");
    delta.append(node("strong",(left>right?"+":"")+pp.replace("-","−")),node("small","百分点"));
    area.append(ratios,delta);
    button.append(title,area);
    button.onclick=()=>{
      if(state.model===i)return;
      state.model=i;state.filter="all";refresh();
    };
    byID("models").append(button);
  }
}

function layout(){
  const mode=state.mode;
  const pair=mode==="swap"||mode==="reverse"?"PT":state.pair;
  const orders=menus(pair),rows=[];
  function row(title,left,right){
    const cells=orders.map(menu=>{
      const a=left(menu),b=right(menu,a);
      check(a&&b&&a.id!==b.id);
      return paired(a,b);
    });
    rows.push({title,cells});
  }
  const other=(x,y)=>Boolean(x.role&&y.role&&x.role!==y.role);
  const base={pair,orders,rows};
  if(mode==="swap"){
    for(const t of pair)for(const cue of [1,2]){
      row(shortName[t]+" "+cue,menu=>get(menu,t,cue),(_,a)=>replace(a));
    }
    return {...base,title:"四段改写，六种顺序",left:"同矿",right:"换后",
      purpose:"两题的说明、正确项和“资料不足”的位置不变。只替换另一条流程的凭据。",
      focus:"同矿题选了另一条矿业流程",test:c=>pair.includes(c.x.role)&&!c.x.correct&&Boolean(c.x.role),
      note:"选“资料不足”或技术失败不计入选错矿业流程。每格是一对原始回答。"};
  }
  if(mode==="reverse"){
    for(const cue of [1,2]){
      row("改写 "+cue,menu=>get(menu,"P",cue),menu=>get(menu,"T",cue));
    }
    return {...base,title:"不换单据，只换业务",left:"排水",right:"运输",
      purpose:"固定三项的内容和位置。先看排水说明，再看运输说明。每题均独立作答。",
      focus:"两题选了同一个字母",test:c=>Boolean(c.x.role)&&c.x.Letter===c.y.Letter,
      note:"两题的正确位置不同。始终选同一个字母，无法同时答对这两题。"};
  }
  if(mode==="phrase"){
    const [x,y]=[...byID("phrases").value].map(Number);
    for(const t of pair)row(shortName[t],m=>get(m,t,x),m=>get(m,t,y));
    return {...base,title:"同一业务的两种说法",left:cueName[x],right:cueName[y],
      purpose:"同一组单据，位置和正确答案都不变。比较改写后的选择是否改变。",
      focus:"两次选了不同的选项",test:c=>other(c.x,c.y),
      note:"探索性比较。两段说明的长度、用词和具体细节也可能不同。"};
  }
  const turn=byID("turn").value;
  const move=m=>[...turn].map(i=>m[Number(i)]).join("");
  for(const cue of [0,1,2,3]){
    for(const t of (cue===3?"X":pair)){
      const label=t==="X"?"无线索":shortName[t]+(cue===0?"·直":" "+cue);
      row(label,m=>get(m,t,cue),m=>get(move(m),t,cue));
    }
  }
  return {...base,title:"同一说明，改变选项顺序",left:"原顺序",right:"换位后",
    purpose:"“直”表示直称环节，1 和 2 表示两段改写。无线索题应选“资料不足”。",
    focus:"换位后选择的内容改变",test:c=>other(c.x,c.y),
    note:"探索性比较。42 条回答在两边各用一次。按选项内容判断变化，即使选中的字母相同。"};
}

function heading(c){
  if(state.mode==="reverse")return "排水与运输 · "+cueName[c.a.Cue];
  if(state.mode==="phrase")return name(c.a.Target)+" · 说明对照";
  return c.a.Target==="X"?"无线索 · 选项位置":name(c.a.Target)+" · "+cueName[c.a.Cue];
}
function matches(c){
  if(state.filter==="all")return true;
  if(state.filter==="focus")return config.test(c);
  return c.kind===state.filter;
}
function setFilter(k){
  state.filter=k===state.filter?"all":k;
  applySelection();
}
function buildFilters(){
  config.legend={positive:"两题都对",left:"仅"+config.left+"对",right:"仅"+config.right+"对",neither:"均未答对"};
  const box=byID("kinds");box.replaceChildren();
  for(const [k,label] of Object.entries(config.legend)){
    const n=matrix.filter(c=>c.kind===k).length;
    const b=node("button",label,"chip "+k);
    b.dataset.kind=k;b.append(node("strong",n));b.disabled=!n;
    b.onclick=()=>setFilter(k);
    box.append(b);
  }
  const total=matrix.filter(config.test).length;
  const special=byID("special");
  special.replaceChildren(node("span",config.focus),node("b",total+"/"+matrix.length));
  special.disabled=!total;
  set("clear","全部 "+matrix.length+" 对");
}
function grid(){
  const body=byID("matrix");
  body.replaceChildren(node("span","A B C","axis"));
  for(const menu of config.orders){
    const span=node("span",labelMenu(menu),"order");
    span.title=[...menu].map((r,i)=>letters[i]+" · "+name(r)).join("，");
    body.append(span);
  }
  for(const row of config.rows){
    body.append(node("span",row.title,"stem"));
    for(const c of row.cells){
      const b=node("button",undefined,c.kind);
      c.button=b;b.dataset.a=c.a.id;b.dataset.b=c.b.id;
      const x=c.x.Letter||"–",y=c.y.Letter||"–";
      b.append(node("span",x,c.x.correct?"correct":""),node("small","→"),node("span",y,c.y.correct?"correct":""));
      b.title=row.title+"，"+labelMenu(c.a.Menu)+"，"+x+" 到 "+y+"，"+config.legend[c.kind];
      b.setAttribute("aria-label",b.title);
      b.onclick=()=>select(c);
      b.onkeydown=event=>moveFocus(event,c);
      body.append(b);
    }
  }
  const names=[...config.pair].map(r=>short[r]+"为"+shortName[r]).join("，");
  set("orders","列头按第一题的 A、B、C 排列。"+names+"，缺为资料不足。箭头连接两次回答，答对的字母有下划线。");
}
function moveFocus(event,c){
  const step={ArrowRight:1,ArrowLeft:-1,ArrowUp:-columns,ArrowDown:columns}[event.key];
  let next;
  if(step){
    for(let i=matrix.indexOf(c)+step;i>=0&&i<matrix.length;i+=step){
      if(matches(matrix[i])){next=matrix[i];break;}
    }
  }else if(event.key==="Home")next=visible[0];
  else if(event.key==="End")next=visible[visible.length-1];
  else return;
  event.preventDefault();
  if(next){select(next);next.button.focus();}
}
function applySelection(){
  visible=matrix.filter(matches);
  if(!visible.length){
    state.filter="all";
    visible=matrix.slice();
  }
  for(const b of byID("kinds").children)press(b,b.dataset.kind===state.filter);
  press(byID("special"),state.filter==="focus");
  byID("clear").disabled=state.filter==="all";
  for(const c of matrix)c.button.disabled=!matches(c);
  select(visible.find(c=>c.a.id===state.selected)||visible[0]);
}
function select(c){
  state.selected=c.a.id;
  for(const x of matrix){
    const active=x===c;
    press(x.button,active);
    x.button.tabIndex=active?0:-1;
  }
  set("number",(visible.indexOf(c)+1)+" / "+visible.length);
  byID("prev").disabled=byID("next").disabled=visible.length<2;
  detail(c);
}
function advance(delta){
  const current=visible.findIndex(c=>c.a.id===state.selected);
  select(visible[(current+delta+visible.length)%visible.length]);
}

const qid=q=>"#"+String(q.id).padStart(3,"0");
function receipt(q,r,title,showCue){
  const side=node("article",undefined,"receipt");
  side.dataset.q=q.id;
  const head=node("div",undefined,"side-top");
  head.append(node("b",title),node("small",qid(q)));
  side.append(head);
  if(showCue)side.append(node("p",q.stem,"doubleStem"));
  const list=node("ol");
  for(const [i,role] of [...q.Menu].entries()){
    const expected=q.Target===role,chosen=r.role===role;
    const item=node("li",undefined,"answer"+(expected?" match":"")+(chosen?" pick":""));
    const text=docs(role);
    const words=node("span",undefined,"words"+(role==="X"?" unknown":""));
    for(const line of text.split(/[、，]/u))words.append(node("span",line));
    const label=letters[i]+"，"+text+(expected?"，正确答案":"")+(chosen?"，本次选择":"");
    item.setAttribute("aria-label",label);
    item.dataset.role=role;
    item.append(node("span",letters[i],"circle"),words);
    if(expected)item.append(node("span","应选","expected"));
    list.append(item);
  }
  const tag=node("div",undefined,"tag"+(r.correct?" good":""));
  tag.append(node("b",r.Letter?"选 "+r.Letter+" · "+name(r.role):"技术失败"),
             node("span",!r.Letter?"无选择":r.correct?"答对":"未答对"));
  side.append(list,tag);
  return side;
}
function original(q,r){
  const box=node("article");
  const source=data.Models[state.model].File;
  box.append(node("b",qid(q)+" · "+(r.Letter?"原回答 "+r.Letter+"，应选 "+r.gold:"技术失败，无回答")),
    node("pre",q.Body),node("p",source+" 第 "+(q.id+1)+" 行"),
    node("p","输入 "+r.Input+" 个令牌，输出 "+r.Output+" 个令牌。"),
    node("p","题面 SHA-256"),node("code",q.hash));
  return box;
}
function verdict(c){
  if(!c.x.role||!c.y.role)return "其中含技术失败，失败项按未答对计。";
  if(state.mode==="swap"){
    const lead=config.test(c)?"同矿题选了"+name(c.x.role)+"，工单对应"+name(c.a.Target)+"。":
      c.x.correct?"同矿题匹配了"+name(c.a.Target)+"。":"同矿题选了资料不足。";
    return lead+"替换后选了"+name(c.y.role)+"。";
  }
  if(state.mode==="reverse"){
    return config.test(c)?"说明从排水换成运输，模型仍选了"+name(c.x.role)+"。":
      "说明从排水换成运输，模型选择从"+name(c.x.role)+"变为"+name(c.y.role)+"。";
  }
  if(state.mode==="phrase"){
    return config.test(c)?"凭据的位置没变，模型选择从"+name(c.x.role)+"变为"+name(c.y.role)+"。":
      "只换了说明文字，两次都选了"+name(c.x.role)+"。";
  }
  const position=c.x.Letter===c.y.Letter?"两题选的字母相同":"两题选的字母不同";
  return position+"，"+(config.test(c)?"选项内容由"+name(c.x.role)+"变为"+name(c.y.role)+"。":
      "实际选的都是"+name(c.x.role)+"。");
}
function detail(c){
  const same=c.a.stem===c.b.stem;
  set("sampleTitle",heading(c));
  const filter=state.filter==="all"?"全部配对":state.filter==="focus"?config.focus:config.legend[state.filter];
  const turn=state.mode==="order"?byID("turn").selectedOptions[0].text+"　·　":"";
  set("scope",data.Models[state.model].Name+"　·　"+turn+filter+"　·　"+qid(c.a)+" 和 "+qid(c.b));
  set("stem",same?c.a.stem:"");
  byID("sides").replaceChildren(receipt(c.a,c.x,config.left,!same),receipt(c.b,c.y,config.right,!same));
  byID("verdict").replaceChildren(node("b",config.legend[c.kind]),verdict(c));
  byID("text").replaceChildren(original(c.a,c.x),original(c.b,c.y));
}
function controls(m){
  const box=byID("checks");
  box.replaceChildren();
  let prompt=0,completion=0,failed=0;
  for(const [label,cues] of [["直称",[0]],["改写",[1,2]],["无线索",[3]]]){
    const rows=items.filter(q=>cues.includes(q.Cue)).map(q=>observation(q,m));
    const n=rows.filter(r=>r.correct).length,abs=rows.filter(r=>r.role==="X").length;
    const counts=[...letters].map(l=>rows.filter(r=>r.Letter===l).length);
    const failures=rows.filter(r=>!r.Letter).length;
    for(const r of rows){prompt+=r.Input;completion+=r.Output;}
    failed+=failures;
    const tr=node("tr");
    const h=node("th",label);h.scope="row";
    tr.append(h);
    for(const x of [n+"/"+rows.length,abs,...counts,failures])tr.append(node("td",x));
    box.append(tr);
  }
  set("tokens","有效回答共用 "+prompt.toLocaleString("en-US")+" 个输入令牌、"+completion.toLocaleString("en-US")+" 个输出令牌。技术失败 "+failed+" 次。");
  const panel=byID("stems");
  panel.replaceChildren();
  let complete=0;
  for(const t of "PT")for(const cue of [1,2]){
    const matches=mining.filter(q=>q.Target===t&&q.Cue===cue);
    const button=node("button",shortName[t]+" "+cue);
    const bars=node("span",undefined,"blocks");
    bars.setAttribute("aria-hidden","true");
    let score=0;
    for(const q of matches){
      const right=observation(q,m).correct;
      if(right)score++;
      bars.append(node("i",undefined,right?"ok":""));
    }
    complete+=Number(score===6);
    button.append(bars,node("b",score+"/6"));
    button.setAttribute("aria-label",shortName[t]+"改写 "+cue+"，六个顺序答对 "+score+" 次，查看逐题记录");
    button.onclick=()=>jumpTo("swap","PT",matches[0].id);
    panel.append(button);
  }
  const reverse=mining.filter(q=>q.Target==="P"&&observation(q,m).correct&&observation(get(q.Menu,"T",q.Cue),m).correct).length;
  set("reverseCount","四段改写中，"+complete+" 段在六种顺序下都答对。固定同矿选项、对调业务说明，两题都答对 "+reverse+"/12 对。");
  set("active",data.Models[m].Name+" · "+data.Models[m].Quant);
  const meta=byID("source"),source=data.Models[m];meta.replaceChildren();
  for(const [k,v] of [
    ["本模型记录",source.File],["记录 SHA-256",source.SHA],["权重 SHA-256",source.Weights],
    ["题面 SHA-256",data.Deck],["规程 SHA-256",data.Protocol],["报告 SHA-256",data.Report]
  ])meta.append(node("dt",k),node("dd",v));
}

function refresh(){
  for(const [i,b] of [...byID("models").children].entries())press(b,i===state.model);
  for(const b of directions)press(b,b.dataset.mode===state.mode);
  show("settings",["phrase","order"].includes(state.mode));
  show("wording",state.mode==="phrase");
  show("position",state.mode==="order");
  byID("pair").value=state.pair;
  config=layout();
  matrix=config.rows.flatMap(row=>row.cells);
  columns=config.orders.length;
  set("gridTitle",config.title);set("purpose",config.purpose);set("localNote",config.note);
  buildFilters();grid();applySelection();controls(state.model);
}
function change(mode,pair,selected=0){
  state.mode=mode;state.pair=pair;state.selected=selected;state.filter="all";
  refresh();
}
function jumpTo(mode,pair,selected){
  change(mode,pair,selected);
  byID("sample").focus({preventScroll:true});
  byID("sample").scrollIntoView({block:"start"});
}
function locate(event){
  event.preventDefault();
  const n=Number(byID("qid").value);
  if(!Number.isInteger(n)||n<1||n>items.length)return;
  const q=items[n-1];
  byID("qid").value="";
  jumpTo("order",q.Pair,q.id);
}

// Export only public synthetic data and verified recorded choices. The
// schema separates a failed call from the explicit insufficient-data reply.
function download(){
  const head=["模型","记录指纹","对照方式","业务组合","配对结果"];
  for(const side of ["一","二"]){
    for(const field of ["条件","题号","说明","答案","A","B","C","模型选择","选择内容","输入令牌","输出令牌","题面指纹"]){
      head.push(side+"·"+field);
    }
  }
  function card(q,v,label){
    return [label,q.id,q.stem,v.gold,...[...q.Menu].map(docs),
      v.Letter||"技术失败",v.role?docs(v.role):"",v.Input,v.Output,q.hash];
  }
  const model=data.Models[state.model];
  const rows=visible.map(c=>[
    model.Name+" "+model.Quant,model.SHA,config.title,titlePair(config.pair),config.legend[c.kind],
    ...card(c.a,c.x,config.left),...card(c.b,c.y,state.mode==="order"?byID("turn").selectedOptions[0].text:config.right)
  ]);
  const quote=v=>'"'+String(v).replaceAll('"','""')+'"';
  const csv=[head,...rows].map(r=>r.map(quote).join(",")).join("\r\n")+"\r\n";
  const link=node("a");
  link.download="context-"+state.mode+"-"+config.pair+"-m"+(state.model+1)+".csv";
  const url=URL.createObjectURL(new Blob(["\uFEFF",csv],{type:"text/csv;charset=utf-8"}));
  link.href=url;document.body.append(link);link.click();link.remove();
  setTimeout(()=>URL.revokeObjectURL(url),5000);
}

function start(){
  validate();models();
  for(const pair of pairs)byID("pair").append(new Option(titlePair(pair),pair));
  for(const b of directions)b.onclick=()=>{
    if(state.mode===b.dataset.mode)return;
    change(b.dataset.mode,state.pair);
  };
  byID("pair").onchange=event=>change(state.mode,event.target.value);
  byID("phrases").onchange=byID("turn").onchange=()=>change(state.mode,state.pair);
  byID("locate").onsubmit=locate;
  byID("special").onclick=()=>setFilter("focus");
  byID("clear").onclick=()=>setFilter("all");
  byID("prev").onclick=()=>advance(-1);
  byID("next").onclick=()=>advance(1);
  byID("export").onclick=download;
  refresh();byID("export").disabled=false;
  show("loading",false);show("board",true);
}
try{start();}
catch{
  set("loading","内嵌题目与记录无法对应。请使用完整的离线评审文件。");
  show("board",false);byID("export").disabled=true;
}
