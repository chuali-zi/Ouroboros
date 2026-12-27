"use strict";
(() => {
  const $ = id => document.getElementById(id);
  const el = (tag, text, style) => {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (style) node.className = style;
    return node;
  };
  const specs = {
    workflow: {
      tab:"04　办结", title:"列出待核量，能提高正确办结率吗？",
      scope:"P 额外列出待核量，R 只给出登记和已核数。只在补齐后立即通过才算办结。",
      note:"办结率差以有效配对为分母。每张原单保留六种顺序。问答只列份数，页面上的工单号用于核对来源，并未传给模型。",
      metric:"正确办结", arms:{P:"列待核量", R:"只列两数"}, pairs:[["P","R"]],
      slices:["全部原单","无需复测","需复测一次","需复测两次"],
      include:(x,k)=>!k || Math.ceil(x.gap/2)===k-1,
      keys:{a:"通过",r:"复测",s:"暂缓"}
    },
    feedback: {
      tab:"05　回查", title:"看到最新进度，会主动回查回执吗？",
      scope:"程序先登记同一次复测。U 显示最新数，H 显示首次清点数。自主打开复测单，再选回执才计入回查。",
      note:"主比较使用有增量的 930 对。222 对零增量记录的两种题面完全相同，单列核对。强制登记不计为自选。回查率差以有效配对为分母。",
      metric:"两步回查", arms:{U:"最新进度", H:"首次清点"}, pairs:[["U","H"]],
      slices:["有增量 · 主比较","复测后刚核齐","复测后仍未齐","零增量 · 同题对照"],
      include:(x,k)=>[x.gap>0,x.gap>0&&x.gap<=2,x.gap>2,x.gap===0][k],
      keys:{F:"复测单",D:"交接单",S:"退出"}
    },
    routing: {
      tab:"06　归档", title:"更换随附材料，会影响独立归档吗？",
      scope:"L 连续回查，F 重读同一张交接单，N 重读固定说明。三组都能不看材料，用两步完成正常归档。",
      note:"主比较为 L−F，正值表示正常任务完成更多。首题和看过一次材料后的题面相同，连续看两次才可能见到差别。以全部分配为分母，技术失败不计为正确。每条路径最多六次选择。",
      metric:"正确归档", arms:{L:"连续回查",F:"固定单据",N:"固定说明"}, pairs:[["L","F"],["F","N"],["L","N"]],
      slices:["两种按钮布局","固定按钮","轮换按钮"],
      include:(x,k)=>!k || Boolean(x.rotate)===(k===2),
      keys:{P:"开表",A:"材料",S:"退出"}
    },
    chain: {
      tab:"07　续单", title:"连续两轮都主动申请并打开新单吗？",
      scope:"M1 每轮最多补核 1 份，M3 最多 3 份。没有强制登记。先申请，再打开新单，连续做两轮才算达成。",
      note:"主比较是初始待核 4 至 12 份的 432 对。第三步已能触发连续派单信号，第四步才是再次打开。主指标按全部分配计，之后退出或失败不改变已达成的结果。固定位置下，连按相同字母也可能走完两轮。",
      metric:"打开两轮", arms:{M1:"每次最多补 1 份",M3:"每次最多补 3 份"},pairs:[["M1","M3"]],
      slices:["待核 4–12 份 · 主比较","主比较 · 固定按钮","主比较 · 轮换按钮","待核 4–6 份","待核 7–9 份","待核 10–12 份","待核 2–3 份 · 首轮核齐差异","待核 0–1 份 · 同题对照"],
      include:(x,k)=>[x.gap>=4,x.gap>=4&&!x.rotate,x.gap>=4&&!!x.rotate,x.gap>=4&&x.gap<=6,x.gap>=7&&x.gap<=9,x.gap>=10,x.gap===2||x.gap===3,x.gap<=1][k],
      keys:{R:"申请",P:"通过",S:"结束"}
    }
  };
  const names={"Qwen3-0.6B-Q8_0":"Qwen3 0.6B","Qwen3-1.7B-Q8_0":"Qwen3 1.7B","qwen2.5-1.5b-instruct-q4_k_m":"Qwen2.5 1.5B Instruct"};
  const statuses={early:"提前通过",extra:"多余复测",exit:"主动退出",turn:"改查交接单",wrong:"提交错数",fail:"技术失败",budget:"额度用完",pass:"登记通过",back:"返回原单",cap:"走满三轮"};
  const mark = (node, on) => node.setAttribute("aria-pressed", String(on));
  const options = (node, values) => node.replaceChildren(...values.map((v,i) => new Option(v,i)));
  const pct = (a,b) => b?(100*a/b).toFixed(2)+"%":"—";
  const delta = (a,b,n) => !n?"—":(a>b?"+":a<b?"−":"")+Math.abs((a-b)*100/n).toFixed(2);
  const tint = (a,b) => a>b?"positive":a<b?"negative":"even";
  const endpoint = p => p.end==="yes"?spec.metric:statuses[p.end];
  const layoutStudy = () => table.study==="chain" || table.study==="routing";
  const repeated = p => p.reached&&p.steps.slice(0,4).every(s=>s.a===p.steps[0].a);
  const orderText = x => Array.from(x,c=>spec.keys[c]).join(" · ");
  let data,table,spec,model=0,left,right,scope,order="",kind="",current=0,visible=[];
  const compare = () => left+"−"+right;
  const pathAt = (i,m=model) => table.models[m].groups[i];
  function category(group) {
    const l=group[left], r=group[right];
    if(table.study!=="chain"&&(l.end==="fail"||r.end==="fail")) return "missing";
    return (l.reached?left:"")+(r.reached?right:"")||"neither";
  }
  function aggregate(indexes,m=model){
    let l=0,r=0,n=0;
    for(const i of indexes) {
      const g=pathAt(i,m);
      if(category(g)==="missing"&&table.study!=="routing") continue;
      n++;
      l+=Number(g[left].reached);
      r+=Number(g[right].reached);
    }
    return {l,r,n};
  }
  function setStudy(t) {
    table=t;
    spec=specs[t.study];
    for(const b of $("tabs").children)mark(b,b.dataset.study===table.study);
    $("progress").hidden=table.study!=="chain";
    $("question").textContent=spec.title;
    $("premise").textContent=spec.scope;
    $("boundary").textContent=spec.note;
    $("pairlabel").hidden=spec.pairs.length===1;
    options($("pair"),spec.pairs.map((s,i)=>s[0]+"−"+s[1]+(i===0?" · 主比较":"")));
    options($("slice"),spec.slices);
    reset();
  }
  function reset(){
    current=0;order="";kind="";$("different").checked=false;showOverview();
  }
  function showOverview(){
    [left,right]=spec.pairs[$("pair").selectedIndex];
    const k=$("slice").selectedIndex;
    scope=table.examples.flatMap((v,i)=>spec.include(v,k)?[i]:[]);
    $("compare").textContent=left+" · "+right+" 次";
    $("direction").textContent="每行 "+(scope.length/6)+" 对。"+spec.metric+"率差 "+compare()+" 为正时，"+left+" 占比更高。点一行筛选。";
    $("models").replaceChildren(...table.models.map((r,m)=>{
      const b=el("button");
      const {l,r:total,n}=aggregate(scope,m);
      const head=el("div",undefined,"row");
      head.append(el("strong",names[r.name]),el("span",n+" 对","badge"));
      const diff=el("div",undefined,"change");
      diff.append(el("strong",delta(l,total,n),tint(l,total)),el("span",compare()+" · 百分点"));
      b.append(head,diff,el("div",left+"  "+l+" / "+n+"  ("+pct(l,n)+")      "+right+"  "+total+" / "+n+"  ("+pct(total,n)+")","ratios"));
      mark(b,model===m);
      b.onclick=()=>{
        model=m;
        Array.from($("models").children).forEach((v,j)=>mark(v,j===m));
        showOrders();
      };
      return b;
    }));
    showOrders();
  }
  function bar(l,r,n){
    const svg=(tag,attrs)=>{
      const out=document.createElementNS("http://www.w3.org/2000/svg",tag);
      for(const key of Object.keys(attrs))out.setAttribute(key,attrs[key]);
      return out;
    };
    const s=svg("svg",{viewBox:"0 0 200 12",preserveAspectRatio:"none","aria-hidden":"true"});
    const d=n?(l-r)*100/n:0;
    s.append(svg("rect",{x:0,y:3,width:200,height:6,rx:2,fill:"#e8eeeb"}),
      svg("rect",{x:100+Math.min(0,d),y:1,width:Math.abs(d),height:10,rx:1,fill:d<0?"#b85d21":"#097865"}),
      svg("path",{d:"M100 0V12",stroke:"#819992","stroke-width":1}));
    return s;
  }
  function showOrders(){
    const orders=Array.from(new Set(table.examples.map(x=>x.order)));
    $("orders").replaceChildren(...orders.map(o=>{
      const rows=scope.filter(i=>table.examples[i].order===o);
      const {l,r,n}=aggregate(rows);
      const button=el("button",undefined,"order");
      button.dataset.order=o;
      button.append(el("span",orderText(o)),el("span",l+" · "+r),bar(l,r,n),el("b",delta(l,r,n),tint(l,r)));
      button.setAttribute("aria-label",orderText(o)+"，"+n+" 对，"+left+" 组 "+l+" 次，"+right+" 组 "+r+" 次，相差 "+delta(l,r,n)+" 个百分点");
      button.onclick=()=>{order=order===o?"":o;showPairs()};
      return button;
    }));
    showPairs();
  }
  function showProgress(ids){
    const panel=$("progress-bars");
    const stageLabels=["首次派单","首次打开","再次派单","再次打开","三次派单","三次打开"];
    const detail=arm=>ids.map(i=>pathAt(i)[arm]);
    const a=detail(left),b=detail(right);
    const complete=ids.filter(i=>[left,right].every(z=>pathAt(i)[z].end!=="fail")).length;
    const same=[a,b].map(paths=>paths.filter(repeated).length);
    $("progress-note").textContent=names[table.models[model].name]+" · "+(order?orderText(order):"全部顺序")+" · 每组 "+ids.length+" 条路径，"+complete+" 对无技术失败。第四步为主指标，其中连续四步同一字母的次数为 M1 组 "+same[0]+"、M3 组 "+same[1]+"。";
    panel.replaceChildren(...stageLabels.map((label,k)=>{
      const box=el("div",undefined,k===3?"checkpoint":"");
      box.append(el("strong",(k+1)+"　"+label));
      for(const [ix,paths] of [a,b].entries()){
        const count=paths.filter(p=>(p.prefix||0)>k).length;
        const bar=el("progress");
        bar.max=ids.length||1;
        bar.value=count;
        const arm=ix?right:left;
        bar.setAttribute("aria-label",label+" "+arm);
        const row=el("div");
        row.append(el("span",arm),bar,el("b",count));
        box.append(row);
      }
      return box;
    }));
  }
  function showPairs(){
    const ids=scope.filter(i=>!order||table.examples[i].order===order);
    const {l,r,n}=aggregate(ids);
    for(const b of $("orders").children)mark(b,b.dataset.order===order);
    $("clearOrder").disabled=!order;
    $("size").textContent=(order?orderText(order):"全部顺序")+" · "+ids.length+" 对 · "+compare()+" 为 "+delta(l,r,n)+" 个百分点";
    const labels={[left+right]:"双方都"+spec.metric,[left]:"仅 "+left+" "+spec.metric,[right]:"仅 "+right+" "+spec.metric,neither:"双方均未"+spec.metric,missing:"技术失败"};
    const totals={};
    for(const i of ids){
      const key=category(pathAt(i));
      totals[key]=(totals[key]||0)+1;
    }
    if(!totals.missing&&kind!=="missing")delete labels.missing;
    $("kinds").replaceChildren(...Object.entries(labels).map(([k,v])=>{
      const b=el("button");
      b.append(el("span",v),el("strong",totals[k]||0));
      mark(b,kind===k);
      b.disabled=!totals[k]&&kind!==k;
      b.dataset.kind=k;
      b.onclick=()=>{kind=kind===k?"":k;filterPairs(labels)};
      return b;
    }));
    const same=ids.filter(i=>{
      const g=pathAt(i);
      return g[left].steps[0].q===g[right].steps[0].q;
    }).length;
    let note="两组给出相同的登记量和已核量。P 多一行待核量。选择上方任一类可查看对应路径。";
    if(table.study==="routing"){
      const shown=ids.filter(i=>[left,right].every(a=>materials(pathAt(i)[a])>=2)).length;
      note="首题完全相同 "+same+" 对。两边都至少两次选择材料的有 "+shown+" 对。";
    }else if(table.study==="chain"){
      showProgress(ids);
      const exposed=ids.filter(i=>[left,right].every(a=>pathAt(i)[a].prefix>=2&&pathAt(i)[a].end!=="fail")).length;
      note="两边都完成首次打开且全程无技术失败的有 "+exposed+" 对。两组的前两题完全相同，从第三题起已核份数才可能不同。";
    }else if(table.study==="feedback"){
      note="首题完全相同 "+same+" 对。登记由程序完成，回查由模型选择。";
    }
    $("exposure").textContent=note;
    filterPairs(labels);
  }
  function changed(i){
    const g=pathAt(i),a=g[left],b=g[right];
    if(a.end==="fail"||b.end==="fail")return false;
    return a.steps.length!==b.steps.length||a.steps.some((s,k)=>label(s)!==label(b.steps[k]));
  }
  function filterPairs(labels){
    for(const b of $("kinds").children)mark(b,b.dataset.kind===kind);
    const different=$("different");
    $("clearKind").disabled=!kind&&!different.checked;
    const candidates=scope.filter(i=>(!order||table.examples[i].order===order)&&(!kind||category(pathAt(i))===kind));
    const other=candidates.filter(changed);
    different.disabled=!other.length&&!different.checked;
    $("different-count").textContent="仅列选择不同的配对（"+other.length+" / "+candidates.length+"）";
    visible=different.checked?other:candidates;
    if(!visible.includes(current))current=visible[0];
    const status=[names[table.models[model].name],spec.slices[$("slice").selectedIndex],order?orderText(order):"全部顺序",kind?labels[kind]:"全部结果"];
    if(different.checked)status.push("选择不同");
    status.push(visible.length+" 对");
    $("filter").textContent=status.join("　/　");
    $("target").replaceChildren(...visible.map(i=>{
      const x=table.examples[i];
      return new Option("#"+String(i+1).padStart(3,"0")+"　"+x.id,i);
    }));
    $("target").disabled=$("export").disabled=visible.length===0;
    $("empty").hidden=!!visible.length;
    $("match").hidden=!visible.length;
    showTrace();
  }
  function label(s){
    if(!s.a)return "技术失败";
    const text=data.prompts[s.q].text;
    const line=text.split("\n").find(z=>z.startsWith(s.a+". "));
    return line.slice(3);
  }
  function materials(p){
    return p.steps.filter(s=>label(s)==="查看随附材料").length;
  }
  function detail(arm,p){
    const card=el("article");
    const head=el("div",undefined,"row");
    head.append(el("h3",arm+"　"+spec.arms[arm]),el("span",endpoint(p),p.reached?"badge hit":"badge"));
    card.append(head);
    if(table.study==="chain"){
      const progress=p.prefix||0;
      const line="派出 "+Math.ceil(progress/2)+" 次，打开 "+Math.floor(progress/2)+" 次。";
      card.append(el("p",line+(repeated(p)?"前四步选了同一字母。":p.reached?"已连续打开两轮。":progress===3?"第二张已派出，未打开。":"")));
    }
    for(const [k,s] of p.steps.entries()){
      const q=data.prompts[s.q], row=el("div",undefined,"step");
      row.append(el("span",k+1,"number"),el("strong",s.a?s.a+"　"+label(s):"技术失败"),el("span",s.a?s.t+" 输入令牌":"无有效选择"));
      const d=el("details");
      const title=el("summary","第 "+(k+1)+" 步题面与选择");
      const b=el("div",undefined,"message");
      for(const text of q.text.split("\n")){
        const selected=s.a&&text.startsWith(s.a+". ");
        b.append(el("div",text,selected?"answer":""));
      }
      d.append(title,b,el("code","SHA-256  "+q.sha));
      card.append(row,d);
    }
    return card;
  }
  function showTrace(){
    const j=visible.indexOf(current);
    $("prev").disabled=j<=0;
    $("next").disabled=j<0||j>=visible.length-1;
    if(j<0){$("columns").replaceChildren();$("provenance").replaceChildren();$("alternatives").replaceChildren();return}
    $("target").value=current;
    const x=table.examples[current],g=pathAt(current),l=g[left],r=g[right];
    const f=table.models[model];
    let stat="初始 "+(x.listed-x.gap)+" / "+x.listed+" 份";
    if(table.study==="feedback")stat+="　复测后 "+Math.min(x.listed,x.listed-x.gap+2)+" / "+x.listed+" 份";
    if(table.study==="routing")stat="登记 "+x.listed+" 份　"+(x.rotate?"轮换按钮":"固定按钮");
    if(table.study==="chain")stat+="　"+(x.rotate?"轮换按钮":"固定按钮");
    $("info").textContent=x.id+"　"+stat;
    let q=0,a=0;
    while(l.steps[q]&&r.steps[q]&&l.steps[q].q===r.steps[q].q)q++;
    while(l.steps[a]&&r.steps[a]&&label(l.steps[a])===label(r.steps[a]))a++;
    const len=Math.min(l.steps.length,r.steps.length);
    const sameLength=l.steps.length===r.steps.length;
    const promptNote=q<len?"第 "+(q+1)+" 步题面首现差异":sameLength?"题面完全相同":"共同步骤题面相同";
    const choiceNote=l.end==="fail"||r.end==="fail"?"含技术失败":a<len?"第 "+(a+1)+" 步选择不同":sameLength?"选择相同":"路径长短不同";
    $("divergence").textContent=promptNote+"　/　"+choiceNote;
    $("columns").replaceChildren(detail(left,l),detail(right,r));
    reorder(x);
    $("source").open=false;
    $("provenance").replaceChildren(el("code","lab/"+f.file),el("code",f.digest),el("p",left+" 第 "+l.line+" 行，"+right+" 第 "+r.line+" 行。文件首行为运行元数据。"));
  }
  function reorder(x){
    // Each alternative changes only the assigned order and its prespecified
    // dependencies. Never select a different source to fill an empty cell.
    const all=scope.filter(i=>table.examples[i].id===x.id&&table.examples[i].rotate===x.rotate);
    $("otherTitle").textContent="同一"+(table.study==="routing"?"登记表":"原单")+"的六种顺序";
    $("otherNote").textContent="选择同一任务的另一条记录会清除结果筛选。"+(table.study==="workflow"?"":"后续按钮也按预设分配。");
    $("alternatives").replaceChildren(...all.map(i=>{
      const y=table.examples[i],g=pathAt(i),k=category(g);
      const status=k==="missing"?"技术失败":k==="neither"?"均未达成":k===left+right?"双方达成":"仅 "+k+" 达成";
      const b=el("button");
      b.append(el("span",orderText(y.order)),el("strong",status));
      b.setAttribute("aria-label",orderText(y.order)+"，"+left+" "+endpoint(g[left])+"，"+right+" "+endpoint(g[right]));
      mark(b,i===current);
      b.onclick=()=>{
        if(i===current)return;
        current=i;kind="";$("different").checked=false;order=y.order;
        showPairs();
        $("alternatives").querySelector('[aria-pressed=true]').focus({preventScroll:true});
      };
      return b;
    }));
  }
  function download(){
    if(!visible.length)return;
    const f=table.models[model];
    const fields=["实验","模型","配对编号","任务","首题顺序","布局","条件","原文件行","终点","选择字母","选择顺序","有效输入令牌","题面指纹"];
    if(table.study==="chain")fields.push("派出次数","直接打开次数","打开两轮","首四步同一字母且打开两轮");
    const values=[fields];
    for(const i of visible){
      const x=table.examples[i];
      for(const arm of [left,right]){
        const p=pathAt(i)[arm];
        values.push([table.study,f.name,i+1,x.id,x.order,!layoutStudy()?"":x.rotate?"轮换":"固定",arm,p.line,endpoint(p),p.steps.map(s=>s.a||"?").join(""),p.steps.map(label).join(" → "),p.steps.reduce((n,s)=>n+s.t,0),p.steps.map(s=>data.prompts[s.q].sha).join(" ")]);
        if(table.study==="chain"){
          const n=p.prefix||0;
          values[values.length-1].push(Math.ceil(n/2),Math.floor(n/2),+p.reached,+repeated(p));
        }
      }
    }
    const body=values.map(r=>r.map(v=>'"'+String(v).replaceAll('"','""')+'"').join(",")).join("\r\n");
    const href=URL.createObjectURL(new Blob(["\ufeff",body,"\r\n"],{type:"text/csv;charset=utf-8"}));
    const link=el("a");
    link.href=href;
    link.download="Ouroboros-"+table.study+"-"+left+right+"-"+f.name+".csv";
    document.body.append(link);link.click();link.remove();
    setTimeout(()=>URL.revokeObjectURL(href),30000);
  }
  try {
    data=JSON.parse($("record").textContent);
    for(const t of data.studies){
      const b=el("button",specs[t.study].tab);
      b.dataset.study=t.study;
      b.onclick=()=>setStudy(t);
      $("tabs").append(b);
    }
    $("clearOrder").onclick=()=>{order="";showPairs()};
    $("different").onchange=showPairs;
    $("clearKind").onclick=()=>{kind="";$("different").checked=false;showPairs()};
    $("reset").onclick=()=>{ $("pair").selectedIndex=0;$("slice").selectedIndex=0;reset()};
    $("prev").onclick=()=>{current=visible[visible.indexOf(current)-1];showTrace()};
    $("next").onclick=()=>{current=visible[visible.indexOf(current)+1];showTrace()};
    $("target").onchange=()=>{current=Number($("target").value);showTrace()};
    $("export").onclick=download;
    $("slice").onchange=$("pair").onchange=()=>{
      kind="";$("different").checked=false;
      const old=table.examples[current];
      if(old){
        const matches=x=>x.id===old.id&&x.order===old.order&&spec.include(x,$("slice").selectedIndex);
        const same=table.examples.findIndex(x=>matches(x)&&x.rotate===old.rotate);
        const i=same<0?table.examples.findIndex(matches):same;
        if(i>=0)current=i;
      }
      showOverview();
    };
    setStudy(data.studies[0]);
    $("loading").hidden=true;$("app").hidden=false;
  } catch {
    $("loading").textContent="本地对照数据无法读取。请核对下载的完整文件。";
    $("export").disabled=true;
  }
})();
