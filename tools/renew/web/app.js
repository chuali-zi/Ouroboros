"use strict";

// Use this page's immutable, hash-pinned script in a one-shot local worker.
// Never interpolate a filename, field, command or uploaded byte into code.
async function startEngine(onExit) {
  const bytes = Uint8Array.from(atob(moduleGzip), ch => ch.charCodeAt(0));
  // Feeding bytes directly avoids a second, opaque-origin Blob load in
  // file-backed WebKit workers. Both the page and worker use this path.
  const data = new ReadableStream({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    }
  }).pipeThrough(new DecompressionStream("gzip"));
  const go = new Go();
  const {instance} = await WebAssembly.instantiate(await new Response(data).arrayBuffer(), go.importObject);
  go.run(instance).then(onExit, onExit);
  if (!globalThis.renewInit(templates)) throw new Error();
  for (const key of ["renewCompare","renewAccept","renewClear","renewZip","renewExample","renewPreview"]) {
    if (typeof globalThis[key] !== "function") throw new Error();
  }
}

function wipe(buffers) {
  for (const a of buffers) if (a instanceof Uint8Array && a.byteLength) a.fill(0);
}

if (typeof document === "undefined") {
  // No window, file picker, storage or network. Transfer the script's
  // own canonical output once. The parent owns cancellation and teardown.
  self.onmessage = async ({data}) => {
    self.onmessage = null;
    const failed = () => self.postMessage(null);
    try {
      if (!Array.isArray(data) || data.length < 6 || data.length > 9) throw new Error();
      await startEngine(failed);
      const message = globalThis.renewCompare(...data);
      const archive = globalThis.renewZip();
      globalThis.renewClear();
      self.postMessage({message,archive}, [archive.buffer]);
    } catch { failed(); }
    finally { if (Array.isArray(data)) wipe(data); }
  };
  return;
}

const packagedScript = document.currentScript.textContent;
let cancelWork = null;

function background(args) {
  return new Promise((resolve,reject) => {
    let worker, url, timer;
    let done = false;
    const finish = value => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (worker) worker.terminate();
      if (url) URL.revokeObjectURL(url);
      cancelWork = null;
      if (value && typeof value.message === "string" && value.message.length <= 256 * 1024 &&
          value.archive instanceof Uint8Array && value.archive.byteLength <= limits.old) resolve(value);
      else reject(new Error());
    };
    try {
      cancelWork = () => finish(null);
      url = URL.createObjectURL(new Blob([packagedScript], {type:"text/javascript"}));
      worker = new Worker(url);
      worker.onmessage = e => finish(e.data);
      worker.onmessageerror = () => finish(null);
      worker.onerror = e => {e.preventDefault(); finish(null);};
      timer = setTimeout(cancelWork, 120000);
      // Transfer the raw input and codebook, keeping only the selected
      // baseline in the parent for an independent comparison on return.
      worker.postMessage(args, args.filter((a,i) => i !== 1 && a instanceof Uint8Array).map(a => a.buffer));
    } catch { finish(null); }
  });
}

const el = id => document.getElementById(id);
const text = (id, value) => {el(id).textContent = value;};
const show = (id, yes = true) => {el(id).hidden = !yes;};
const number = n => String(n).padStart(2, "0");
const empty = () => new Uint8Array(0);
const limits = {old: 600 * 1024, new: 1024 * 1024, map: 64 * 1024};
const pickErrors = {
  old: "请选择一份非空的上批 ZIP，最大 600 KiB。",
  new: "请选择一份非空的新样本，最大 1 MiB。",
  map: "请选择一份非空的码表 JSON，最大 64 KiB。"
};
const uploadMode = sample => sample === "upload" || sample === "mapped";
const codeMode = sample => sample === "codes" || sample === "mapped";
const pairedSample = sample => sample === "nine" || sample === "twelve";
const eventSample = sample => pairedSample(sample) || codeMode(sample) || sample === "private" || sample === "sequence" ||
  sample === "time" || (sample === "upload" && el("events").checked);
const families = {people: "人员", contact: "联系方式", notes: "备注"};
const impacts = {
  paths: "设备与流程覆盖", shifts: "交接班次", load: "附件档与清点规则",
  order: "批内序号", evidence: "复核依据与合成文件", insufficient: "工单支持不足"
};
const unavailable = "未能载入本地规则。请使用支持 WebAssembly 和 DecompressionStream 的新版浏览器。";
const verdicts = {
  same: "内容一致", variant: "仅变体变化", changed: "对应有变",
  missing: "本批未见", added: "本批新增", ambiguous: "对应不唯一", initial: "首次生成"
};
let ready = false, busy = false, revision = 0;
const selected = {old: null, new: null, map: null};
const downloads = new Map();
let processed = false;

function node(tag, value, cls) {
  const n = document.createElement(tag);
  if (value !== undefined) n.textContent = value;
  if (cls) n.className = cls;
  return n;
}

function revoke(key) {
  const entry = downloads.get(key);
  if (!entry) return;
  clearTimeout(entry.timer);
  URL.revokeObjectURL(entry.url);
  downloads.delete(key);
}

function missingFiles() {
  const sample = el("sample").value;
  const needs = [];
  if (el("base").value === "zip" && !selected.old) needs.push("上批完整 ZIP");
  if (uploadMode(sample) && !selected.new) needs.push(sample === "mapped" ? "本批事件 CSV" : "新样本");
  if (sample === "mapped" && !selected.map) needs.push("配套码表 JSON");
  return needs;
}

function eventOptions(sample, zip) {
  const local = uploadMode(sample), eligible = eventSample(sample), pair = pairedSample(sample);
  const shortcut = !zip && !local && !eligible;
  show("tryMinimize", shortcut);
  show("trySensitivity", shortcut);
  show("eventOptions", eligible || local);
  el("eventOptions").classList.toggle("locked", !eligible);
  show("eventPrompt", !eligible);
  show("minimizeToggle", eligible);
  for (const key of ["minimize", "sensitivity"]) {
    el(key).disabled = !ready || !eligible;
    show(key + "Help", eligible);
    el(key).setAttribute("aria-describedby", eligible ? key + "Help" : "eventPrompt");
  }
  text("sensitivityHelp", pair ? "早班排水、夜班排水、早班运输各" + (sample === "nine" ? "三" : "四") +
    "单。两份完整样例在同一变体下摘要相同。勾选后，少一单有变化就暂停下载。" :
    "勾选后，每次移除一张完整工单再生成。结果变化或检查超限时暂停下载。" + (local ? "大表复核可能耗时较长。" : ""));
  show("switchSample", pair);
  text("switchSample", sample === "nine" ? "改看补充样例" : "改看临界样例");
}

function inputs() {
  const zip = el("base").value === "zip";
  const sample = el("sample").value;
  const local = uploadMode(sample), mapped = sample === "mapped";
  show("picks", zip || local);
  show("oldPick", zip);
  show("newPick", local);
  show("mapPick", mapped);
  show("eventSwitch", !mapped);
  show("codeKit", codeMode(sample));
  el("picks").classList.toggle("mapped", mapped);
  el("csvExample").disabled = el("mapExample").disabled = busy || !ready;
  const event = mapped || el("events").checked;
  eventOptions(sample, zip);
  text("newTitle", mapped ? "本批闭单事件" : "本批授权小样");
  text("chooseNew", mapped ? "选择事件 CSV" : "选择新样本");
  el("newFile").accept = event ? ".csv,text/csv" : ".csv,.json,text/csv,application/json";
  text("inputHint", mapped && el("minimize").checked ? "码表只对应保留的业务列。待移除的附带列不得用作业务字段。" :
    mapped ? "只留码表指定的列。每行记录一个环节，每张单的事件须完整。" :
    event ? "闭单 CSV，使用事件序号或事件时间。每单应有可用的附件数和班次。" :
    "普通 CSV 或扁平 JSON。NaN 等占位符可能被当作有效工单号或分区。闭单请优先用事件表或“本机表＋码表”。");
  text("oldStatus", selected.old ? "上批包已选择" : "待选择");
  const prompt = processed ? "再次复核请重选" : "待选择";
  text("newStatus", selected.new ? "新样本已选择" : prompt);
  text("mapStatus", selected.map ? "码表已选择" : prompt);
  const run = el("compare");
  const slot = el(zip || local ? "localRun" : "sampleRun");
  if (run.parentNode !== slot) slot.append(run);
  show("localRun", zip || local);
  show("sampleRun", !zip && !local);
  el("inputs").classList.toggle("with-files", zip || local);
  run.disabled = !ready || busy || missingFiles().length !== 0;
  run.textContent = busy ? "正在复核…" : "生成并复核";
  const noBase = el("base").value === "none";
  show("scope", (noBase && !pairedSample(sample) && sample !== "private") || zip || local);
  if (noBase) text("scope", "首次建批没有旧版对照。已有基准时，请改选本机 ZIP，避免漏查变动。");
  else if (zip && local) text("scope", "每个区域可拖入一份文件。页面不显示文件名。复核前请确认来源和权限。");
  else if (zip || local) text("scope", "本次对照包含内置样例，仅供练习。正式复核请同时选用本机 ZIP 和本机输入。");
  else text("scope", "");
}

function pending(title, message, warning = "") {
  text("waitTitle", title);
  text("waitText", message);
  text("error", warning);
  show("error", !!warning);
  show("waiting");
  text("live", title + "。" + message);
}

// Invalidate first, including the export still held by the Go runtime.
// A late File.arrayBuffer result has no authority over a newer run.
function invalidate() {
  revision++;
  if (cancelWork) cancelWork();
  busy = false;
  for (const key of downloads.keys()) revoke(key);
  text("kitStatus", "");
  el("output").replaceChildren();
  show("output", false);
  if (ready) {
    try { globalThis.renewClear(); }
    catch { runtimeError(); }
  }
  return revision;
}

function reset() {
  for (const key of Object.keys(selected)) {
    selected[key] = null;
    el(key + "File").value = "";
    el(key + "Pick").classList.remove("drag");
  }
  processed = false;
  el("codeHelp").open = false;
  el("base").value = "demo";
  el("sample").value = "missing";
  el("variant").value = "0";
  el("variant").removeAttribute("aria-invalid");
  el("events").checked = false;
  resetOptions();
}

function clear() {
  reset();
  invalidate();
  if (!ready) return;
  inputs();
  pending("已清空", "已移除文件选择和复核结果。可以重新选择文件，或恢复同矿示例。");
}

function runtimeError() {
  ready = false;
  reset();
  invalidate();
  inputs();
  for (const control of document.querySelectorAll("button,select,input")) control.disabled = true;
  text("runtime", "未能载入");
  pending("本地规则不可用", unavailable);
}

function changed(auto = false) {
  if (!ready) return;
  invalidate();
  if (!ready) return;
  inputs();
  if (auto && el("base").value !== "zip" && !uploadMode(el("sample").value)) {
    compare();
    return;
  }
  const needs = missingFiles();
  pending(needs.length ? "等待本机文件" : "等待重新复核", needs.length ?
    "请选择" + needs.join("、") + "，再点“生成并复核”。" : "点击“生成并复核”查看本次结果。");
}

function acceptFile(key, files) {
  if (!ready || el(key + "Pick").hidden) return;
  const file = files.length === 1 ? files[0] : null;
  const valid = file && file.size > 0 && file.size <= limits[key];
  selected[key] = valid ? file : null;
  changed();
  if (!valid && ready) pending("文件未读取", "已撤销上次复核结果。", pickErrors[key]);
}

function fileHandlers(key, button) {
  const pick = el(key + "Pick");
  const input = el(key + "File");
  const choose = el(button);
  choose.addEventListener("click", () => input.click());
  input.addEventListener("change", () => {
    const chosen = Array.from(input.files);
    input.value = "";
    acceptFile(key, chosen);
  });
  pick.addEventListener("dragover", e => {
    e.preventDefault();
    pick.classList.add("drag");
  });
  pick.addEventListener("dragleave", () => pick.classList.remove("drag"));
  pick.addEventListener("drop", e => {
    e.preventDefault();
    pick.classList.remove("drag");
    acceptFile(key, Array.from(e.dataTransfer.files));
  });
}

const digest = s => typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
const label = s => typeof s === "string" && s.length > 0 && s.length <= 512 && !/[<>\u0000-\u001f]/.test(s);
const labels = a => Array.isArray(a) && a.length <= 64 && a.every(label);
const between = (x, lo, hi) => Number.isInteger(x) && x >= lo && x <= hi;

function flow(f, i) {
  return f.index === i + 1 && label(f.industry) && labels(f.equipment) && f.equipment.length &&
    labels(f.stages) && f.stages.length >= 3 && label(f.basis) && label(f.assets) && label(f.process) &&
    label(f.load) && label(f.shifts) && labels(f.notes) && between(f.variant, 1, 9999) &&
    between(f.max_pending, 1, 12) && between(f.per_check, 1, f.max_pending) &&
    digest(f.scenario_sha256) && digest(f.review_sha256);
}

// Validate the display contract. Only Go decides correspondence and release
// eligibility. Neither position nor a matching digest grants permission.
function valid(r, hasOld, eventMode, sensitivity, minimize) {
  if (!r || r.schema !== "ouroboros-renew-v1" || !["initial", "same", "variant", "review"].includes(r.status) ||
    r.source !== (eventMode ? "events" : "adapter") || r.exportable !== (r.status !== "review") ||
    !labels(r.reasons) || !digest(r.candidate_sha256) ||
    (hasOld ? !digest(r.baseline_sha256) : r.baseline_sha256 !== "") ||
    !Array.isArray(r.before) || !Array.isArray(r.after) || !Array.isArray(r.matches) ||
    (hasOld ? !between(r.before.length, 1, 8) : r.before.length !== 0) ||
    !between(r.after.length, 1, 8) || !r.before.every(flow) || !r.after.every(flow) ||
    !between(r.matches.length, 1, 16)) return false;
  if (eventMode && (!r.quality || typeof r.quality.missing_load !== "boolean" ||
    typeof r.quality.missing_shift !== "boolean")) return false;
  if (minimize) {
    const m = r.minimization;
    if (!eventMode || !m || m.local_keys !== true || Object.keys(m).length !== 4 ||
      !Object.keys(families).every(k => typeof m[k] === "boolean")) return false;
  } else if (r.minimization !== undefined) return false;
  if (sensitivity) {
    const s = r.sensitivity, keys = Object.keys(impacts);
    if (!eventMode || !s || !["stable", "changed", "limited", "deferred"].includes(s.state) ||
        !keys.every(k => typeof s[k] === "boolean") ||
        (s.state === "changed") !== keys.some(k => s[k]) ||
        (s.state === "stable") !== r.exportable || (!r.exportable && !r.reasons.length)) return false;
  } else if (r.sensitivity !== undefined) return false;
  if (r.exportable && (r.reasons.length || (r.status === "initial") === hasOld ||
    (eventMode && (r.quality.missing_load || r.quality.missing_shift)))) return false;
  const old = new Set(), current = new Set();
  for (const m of r.matches) {
    if (!Object.prototype.hasOwnProperty.call(verdicts, m.verdict) || !labels(m.changes) ||
      !between(m.from, 0, r.before.length) || !between(m.to, 0, r.after.length) ||
      (!m.from && !m.to) || old.has(m.from) || current.has(m.to)) return false;
    if (m.from) old.add(m.from);
    if (m.to) current.add(m.to);
    const both = !!(m.from && m.to);
    if (both !== ["same", "variant", "changed"].includes(m.verdict) ||
      (m.verdict === "missing" && !m.from) || (["added", "initial"].includes(m.verdict) && !m.to) ||
      (r.exportable && m.verdict !== r.status)) return false;
  }
  return old.size === r.before.length && current.size === r.after.length;
}

async function compare(manual = false) {
  if (!ready || busy) return;
  const token = invalidate();
  if (!ready) return;
  const base = el("base").value, sample = el("sample").value;
  const v = el("variant").value;
  if (!/^[0-9]{1,4}$/.test(v)) {
    inputs();
    el("variant").setAttribute("aria-invalid", "true");
    el("variant").focus();
    pending("未复核", "请输入 0 到 9999 之间的整数变体。");
    return;
  }
  el("variant").removeAttribute("aria-invalid");
  const zip = base === "zip", upload = uploadMode(sample), mapped = sample === "mapped";
  const eventMode = eventSample(sample), sensitivity = el("sensitivity").checked, minimize = el("minimize").checked;
  if (missingFiles().length) { changed(); return; }
  const prior = selected.old, next = selected.new, book = selected.map;
  if (upload) {
    selected.new = selected.map = null;
    processed = false;
  }
  busy = true;
  inputs();
  pending("正在复核", sensitivity ? "在本机复核整批工单。大表检查可能耗时较长，请稍候。" : "在本机计算合成流程与两个批次的对应关系。");
  let old = empty(), raw = empty(), mapping = empty(), archive = empty();
  let offloaded = false;
  try {
    if (zip) old = new Uint8Array(await prior.arrayBuffer());
    if (token !== revision) return;
    if (mapped) {
      mapping = new Uint8Array(await book.arrayBuffer());
      if (token !== revision) return;
    }
    if (upload) {
      raw = new Uint8Array(await next.arrayBuffer());
      if (token !== revision) return;
      processed = true;
    }
    // Omitting the optional mapping is different from a selected empty file.
    const args = [base, old, upload ? "upload" : sample, raw, Number(v), upload && eventMode];
    if (mapped || sensitivity || minimize) args.push(mapped ? mapping : null);
    if (sensitivity || minimize) args.push(sensitivity);
    if (minimize) args.push(true);
    // Keep interactive controls responsive while larger local histories
    // are processed. Built-in demos and small samples avoid worker startup.
    offloaded = upload && (raw.byteLength > 65536 || (sensitivity && raw.byteLength > 16384));
    let message;
    if (offloaded) {
      pending("正在后台复核", "大表在本机处理。清空或切换样本可取消，不会保留上次下载。");
      ({message, archive} = await background(args));
    } else {
      message = globalThis.renewCompare(...args);
    }
    if (token !== revision) return;
    const result = JSON.parse(message);
    if (token !== revision) return;
    if (label(result.error)) {
      invalidate();
      if (ready) {
        inputs();
        pending("未生成可用结果", sample === "private" && !minimize && !zip ?
          "此练习含额外的人员、联系方式和备注列。关闭自动去除时，标准事件表会拒绝这些列。" :
          mapped ? "请核对文件与码表，重新选择事件 CSV 和码表 JSON。" :
            "请检查来源、格式和流程范围，再重新复核。", result.error);
      }
      return;
    }
    if (!valid(result.report, base !== "none", eventMode, sensitivity, minimize)) throw new Error();
    if (offloaded) {
      if (result.report.exportable) {
        if (!globalThis.renewAccept(new TextEncoder().encode(message), archive, base, old, Number(v))) throw new Error();
      } else if (archive.byteLength) throw new Error();
    }
    draw(result.report, token, manual);
  } catch {
    if (token !== revision) return;
    invalidate();
    if (ready) {
      inputs();
      pending("复核未完成", offloaded ?
        "本机后台计算或交接核验未完成，已撤销本次结果。可改用本机 renew 命令复核。" :
        "文件读取或结果检查失败。请核实来源并重新选择本机文件。");
    }
  } finally {
    wipe([old, raw, mapping, archive]);
    if (token === revision) {
      busy = false;
      inputs();
    }
  }
}

function offer(bytes, type, filename) {
  revoke(filename);
  const url = URL.createObjectURL(new Blob([bytes], {type}));
  const timer = setTimeout(() => revoke(filename), 30000);
  downloads.set(filename, {url, timer});
  const a = node("a");
  a.href = url;
  a.download = filename;
  document.body.append(a);
  try { a.click(); }
  finally { a.remove(); }
}

// The only input-like downloads are the two pinned public fixtures.
function example(csv) {
  if (!ready || busy || el("codeKit").hidden) return;
  let bytes;
  try {
    bytes = globalThis.renewExample(csv ? "codes" : "mapping");
    if (!(bytes instanceof Uint8Array) || !bytes.byteLength || bytes.byteLength > limits.map) throw new Error();
    if (csv) offer(bytes, "text/csv;charset=utf-8", "mine-codes.csv");
    else offer(bytes, "application/json", "mine-mapping.json");
    text("kitStatus", csv ? "已请求下载内置合成 CSV。" : "已请求下载内置码表 JSON。");
  } catch {
    text("kitStatus", "未能取得内置范本，请重新打开复核台。");
  } finally {
    if (bytes instanceof Uint8Array) bytes.fill(0);
  }
}

function download(token) {
  if (!ready || busy || token !== revision || !el("save") || el("save").disabled) return;
  let bytes;
  try {
    bytes = globalThis.renewZip();
    if (!(bytes instanceof Uint8Array) || !bytes.byteLength || bytes.byteLength > limits.old) throw new Error();
    offer(bytes, "application/zip", "ouroboros-renew.zip");
    text("saved", "已请求下载本批合成 ZIP。请人工核验并单独保管旧版。");
  } catch {
    invalidate();
    if (ready) {
      inputs();
      pending("未能生成合成包", "已撤销此次结果，请重新复核。");
    }
  } finally {
    if (bytes instanceof Uint8Array) bytes.fill(0);
  }
}

function summarize(r, sample) {
  const shifted = r.matches.find(m => m.from && m.to && m.from !== m.to);
  const missing = r.matches.some(m => m.verdict === "missing");
  const many = r.matches.some(m => m.verdict === "ambiguous");
  const changed = r.matches.some(m => m.verdict === "changed");
  const gap = r.quality && (r.quality.missing_load || r.quality.missing_shift);
  const hasOld = r.before.length > 0;
  const equipment = f => f.equipment.length === 1 ? f.equipment[0] : "多类设备";
  if (r.sensitivity && r.sensitivity.state === "changed") return [
    hasOld ? "暂停换批" : "暂停建批",
    (hasOld ? "完整样本能与上批对应。" : "完整样本能生成流程。") + "少一张工单，结果就可能变化。",
    "先核实取样范围", "请补充同一业务范围内的独立闭单记录，再用完整样本复核。不要复制已有工单。"
  ];
  if (r.sensitivity && r.sensitivity.state === "limited") return [
    hasOld ? "暂停换批" : "暂停建批", "工单结构超出本机检查范围，不能确认少一张时结果是否一致。",
    "请核实业务边界", "由业务负责人确认是否存在可独立复核的范围。请勿删单凑数。"
  ];
  if (r.status === "initial") return [
    "首批已生成", r.sensitivity ? "逐一移除一张工单，合成文件均不变。候选包可供首次人工验收。" :
      sample === "private" ? "已移除附带列。不同分区的同号工单分开处理。" : "当前没有上批基准。候选包可供首次人工验收。",
    "先核对，再留存", "请逐条确认行业、设备、交接顺序与隐私范围。验收后保留完整 ZIP 和独立记录的批次摘要。"
  ];
  if (r.status === "same") return [
    "两批内容一致", "各流程都能唯一对应，同一变体下的场景与复核报告一致。",
    "核对复核范围", "请确认两批来自同一业务范围。即使内容相同，也需核实是否漏采少数流程。"
  ];
  if (r.status === "variant") return [
    "仅合成变体变化", "还原为上批变体后，两批文件一致。更换合成编号不代表业务发生变化。",
    "新文件单独验收", "可下载本批候选包。请核对新场景和复核报告的完整摘要，使用前重新验收。"
  ];
  let lead = hasOld ? "本批无法完整沿用旧版，请核实变化后重新复核。" : "当前样本不足以建立可靠基准。";
  let todo = "查看暂停原因，复核设备、流程顺序、附件档和班次。核实来源后再生成。";
  if (shifted) {
    const oldSlot = r.before[shifted.to - 1];
    const same = number(shifted.to);
    lead = (oldSlot ? "上批 " + same + " 是" + equipment(oldSlot) + "。" : "") +
      "本批 " + same + " 是" + equipment(r.after[shifted.to - 1]) + "，对应上批 " + number(shifted.from) + "。";
  }
  if (missing) {
    todo = "向业务方确认未见流程的取样范围和完整工单。未见不等于停用，请保留原版。";
  } else if (many) {
    todo = "同一路径出现多个候选。请核对工单分区和流程分组，再按来源分别复核。";
  } else if (gap) {
    todo = "检查每张单的附件档和班次，补齐缺失值或核对冲突后重新选取事件表。";
  } else if (changed) {
    todo = "展开对应项核对有变化的规则和复核依据，再交由业务负责人确认。";
  }
  return [hasOld ? "暂停换批" : "暂停建批", lead, missing ? "先核实未见的流程" : "需要人工核实", todo];
}

function minimizeDetail(m) {
  const removed = Object.keys(families).filter(k => m[k]).map(k => families[k]);
  return (removed.length ? "已移除" + removed.join("、") + "列。" : "未匹配指定列。") +
    "已用本批临时编号关联工单。";
}

function sensitivityDetail(s) {
  if (!s) return "未启用";
  if (s.state === "stable") return "每种情形下合成文件均不变，仍需核实样本覆盖范围。";
  if (s.state === "limited") return "超出检查上限，未作抽样推断。";
  if (s.state === "deferred") return "常规复核已暂停，暂未执行此项检查。";
  return "可能受影响的项目 · " + Object.keys(impacts).filter(k => s[k]).map(k => impacts[k]).join("、");
}

function toggle(button, panel, openLabel, closeLabel) {
  const display = open => {
    panel.hidden = !open;
    button.setAttribute("aria-expanded", String(open));
    button.textContent = open ? closeLabel : openLabel;
  };
  display(false);
  button.addEventListener("click", () => display(panel.hidden));
  return display;
}

function column(item, old, verdict) {
  const block = node("span", undefined, "flow" + (item ? "" : " absent"));
  const side = old ? "上批" : "本批";
  if (!item) {
    const explanation = verdict === "ambiguous" ? "无法唯一对应" :
      verdict === "initial" ? "首次建批" : old ? "无对应基准" : "未形成对应流程";
    block.append(node("small", side), node("span", explanation));
    return block;
  }
  const top = node("span", undefined, "flow-name");
  top.append(node("span", side + " " + number(item.index), "index"),
    node("strong", item.equipment.join("、")));
  block.append(top, node("span", item.stages.join(" → "), "route"));
  return block;
}

function detailItem(label, value, different) {
  const field = node("div", undefined, different ? "different" : "");
  field.append(node("dt", label), node("dd", value));
  return field;
}

function fingerprint(title, hash, different) {
  const box = node("div", undefined, "fingerprint" + (different ? " different" : ""));
  box.append(node("strong", title), node("code", hash));
  return box;
}

function detail(item, peer, side) {
  const card = node("div", undefined, "detail");
  const facts = node("dl");
  const add = (name, format) => facts.append(detailItem(name, format(item), peer && format(item) !== format(peer)));
  add("行业", f => f.industry);
  add("设备", f => f.equipment.join("、"));
  add("环节", f => f.stages.join(" → "));
  add("附件档", f => f.load);
  add("清点", f => "上限 " + f.max_pending + " 份 · 每次最多 " + f.per_check + " 份");
  add("班次", f => f.shifts);
  add("行业依据", f => f.basis);
  add("设备依据", f => f.assets);
  add("顺序依据", f => f.process);
  add("复核提示", f => f.notes.join(" ") || "无");
  add("合成变体", f => String(f.variant));
  card.append(node("h4", side + " " + number(item.index)), facts,
    fingerprint("场景 SHA-256", item.scenario_sha256, peer && peer.scenario_sha256 !== item.scenario_sha256),
    fingerprint("复核报告 SHA-256", item.review_sha256, peer && peer.review_sha256 !== item.review_sha256));
  return card;
}

function pairCard(r, m, i) {
  const old = r.before[m.from - 1], current = r.after[m.to - 1];
  const card = node("article", undefined, "pair");
  const button = node("button", undefined, "line " + m.verdict);
  const changes = node("div", undefined, "extra reveal");
  changes.id = "match-" + i;
  button.setAttribute("aria-controls", changes.id);
  const middle = node("span", undefined, "relation");
  middle.append(node("strong", verdicts[m.verdict]));
  if (old && current) {
    let comparison = (old.scenario_sha256 === current.scenario_sha256 ? "场景相同" : "场景不同") +
      (old.review_sha256 === current.review_sha256 ? " · 报告相同" : " · 报告不同");
    if (m.from !== m.to) comparison = "序号 " + number(m.from) + " → " + number(m.to) + " · " + comparison;
    middle.append(node("small", comparison));
  }
  const affordance = node("span", undefined, "indicator");
  button.append(column(old, true, m.verdict), middle, column(current, false, m.verdict), affordance);
  if (m.changes.length) {
    const list = node("ul");
    for (const msg of m.changes) list.append(node("li", msg));
    changes.append(list);
  }
  const fields = node("div", undefined, "detail-grid");
  if (old) fields.append(detail(old, current, "上批"));
  if (current) fields.append(detail(current, old, "本批"));
  changes.append(fields);
  card.append(button, changes);
  el("flows").append(card);
  const set = open => {
    button.setAttribute("aria-expanded", String(open));
    changes.hidden = !open;
    affordance.textContent = open ? "收起" : "详情";
  };
  set(false);
  return {button, changes, set};
}

function showMatches(r) {
  const controls = r.matches.map((m, i) => pairCard(r, m, i));
  const all = el("expand");
  const update = () => {
    const open = controls.every(c => !c.changes.hidden);
    all.setAttribute("aria-expanded", String(open));
    all.textContent = open ? "收起全部详情" : "展开全部详情";
  };
  for (const c of controls) c.button.addEventListener("click", () => {
    c.set(c.changes.hidden);
    update();
  });
  all.addEventListener("click", () => {
    const open = controls.some(c => c.changes.hidden);
    for (const c of controls) c.set(open);
    update();
  });
}

// Display only a replay of this exact candidate. The two real local books
// and the checks against their archive receipts live in the Go runtime.
function boundPreview(p, f) {
  if (!p || p.index !== f.index || p.group !== f.equipment[0] + " · 甲组" ||
    p.scenario_sha256 !== f.scenario_sha256 || p.review_sha256 !== f.review_sha256 ||
    p.per_check !== f.per_check || !Array.isArray(p.stages) || p.stages.length !== f.stages.length ||
    !p.stages.every((s, i) => s === f.stages[i])) return false;
  const path = (a, returns) => a && a.returns === returns && a.source === 1 &&
    a.next === f.equipment.length * 2 + 1 && a.archive_step === f.stages.length + 2 * returns &&
    a.steps === a.archive_step + 1 && between(a.total, 1, f.max_pending) &&
    a.checks === Math.ceil(a.total / p.per_check) &&
    (a.total <= p.per_check ? a.after_one === 2 && a.checked === 0 :
      a.after_one === 1 && a.checked === p.per_check);
  return path(p.direct, 0) && path(p.returned, 1) && p.returned.total === p.direct.total + 1;
}

function pathCard(a, p) {
  const card = node("div", undefined, "path");
  const verdict = a.returns ? "第 2 步退回，再归档" : "直接归档";
  const first = a.after_one === 1 ?
    "仍在首岗，已核 " + a.checked + " / " + a.total + " 份。" :
    "首岗已核齐，进入“" + p.stages[a.after_one - 1] + "”。";
  card.append(node("h4", verdict),
    node("strong", "每岗 " + a.total + " 份 · 首岗需 " + a.checks + " 次"),
    node("p", "第 " + a.archive_step + " 步归档单 " + number(a.source) + "，生成接续单 " + number(a.next) + "。"),
    node("p", "第 " + a.steps + " 步核对接续单。" + first));
  return card;
}

function preview(r, token) {
  const open = el("previewToggle"), flow = el("previewFlow"), result = el("previewResult");
  show("preview");
  show("previewLabel", r.after.length > 1);
  for (const f of r.after) {
    const option = node("option", number(f.index) + " · " + f.equipment.join("、"));
    option.value = String(f.index);
    flow.append(option);
  }
  const replay = () => {
    if (token !== revision || el("previewBody").hidden) return;
    result.replaceChildren();
    try {
      const f = r.after[Number(flow.value) - 1];
      const {preview: p} = JSON.parse(globalThis.renewPreview(f.index));
      if (token !== revision) return;
      if (!boundPreview(p, f)) throw new Error();
      const count = p.returned.checks - p.direct.checks;
      const delta = count ? "首岗多核 " + count + " 次" : "首岗核对次数不变";
      const cards = node("div", undefined, "paths");
      cards.append(pathCard(p.direct, p), pathCard(p.returned, p));
      result.append(
        node("p", "本批 " + number(f.index) + " · " + p.group + " · 每次最多核 " + p.per_check + " 份", "group"),
        node("p", p.stages.join(" → "), "route"),
        node("h3", "退回后，接续单每岗多 1 份，" + delta + "。"),
        cards,
        node("p", "两条路径都回查了归档回执，按原步号重试也没有重复派单。步号只计新登记。接续单实际各核一次，首岗所需总次数按每次上限计算。", "hint"));
    } catch {
      if (token !== revision) return;
      invalidate();
      if (ready) {
        inputs();
        pending("接续演示未完成", "无法核验所选流程的文件与账本，已撤销此次结果。请重新复核。");
      }
    }
  };
  open.addEventListener("click", () => {
    if (token !== revision) return;
    const expand = el("previewBody").hidden;
    el("preview").classList.toggle("expanded", expand);
    open.setAttribute("aria-expanded", String(expand));
    open.textContent = expand ? "收起演示" : "展开演示";
    show("previewHint", !expand);
    show("previewBody", expand);
    if (expand) replay();
    else result.replaceChildren();
  });
  flow.addEventListener("change", replay);
}

function draw(r, token, manual) {
  const base = el("base").value, sample = el("sample").value;
  const [title, lead, action, instruction] = summarize(r, sample);
  const origin = base === "none" ? "首次建批" : base === "zip" ? "本机 ZIP" : "同矿样例";
  const input = sample === "private" ? "字段样例" : sample === "nine" ? "临界样例" : sample === "twelve" ? "补充样例" :
    uploadMode(sample) ? "本机样本" : "合成样例";
  const how = codeMode(sample) ? "企业编码" : r.source === "events" ? "标准事件表" : "普通适配";
  el("output").replaceChildren(el("result").content.cloneNode(true));
  el("conclusion").classList.toggle("hold", !r.exportable);
  text("source", origin + " → " + input + " · " + how);
  text("variantLabel", "变体 " + (r.before.length ? r.before[0].variant + " → " : "") + r.after[0].variant);
  text("verdict", title);
  text("headline", lead);
  text("previous", r.before.length || "无");
  text("current", r.after.length);
  text("paired", r.before.length ? r.matches.filter(m => m.from && m.to).length : "—");
  text("nextTitle", action);
  text("next", instruction);
  if (r.source === "events") {
    const condition = missing => missing ? "有缺失或冲突" : "每单均有可用值";
    el("quality").replaceChildren(node("span", "附件档" + condition(r.quality.missing_load)), node("span", " · "),
      node("span", "班次" + condition(r.quality.missing_shift)));
    show("quality");
    if (r.minimization) {
      text("minimizeDetail", minimizeDetail(r.minimization));
      show("minimizeResult");
    }
    text("sensitivityDetail", sensitivityDetail(r.sensitivity));
    el("sensitivityResult").classList.toggle("checked", !!r.sensitivity);
    show("sensitivityResult");
  }
  if (r.reasons.length) {
    for (const reason of r.reasons) el("reasons").append(node("li", reason));
    show("why");
    toggle(el("why"), el("reasons"), "查看 " + r.reasons.length + " 条暂停原因", "收起暂停原因");
  }
  showMatches(r);
  show("coverage", r.matches.some(m => m.verdict === "missing"));
  if (r.baseline_sha256) el("digestBox").append(fingerprint("上批基准", r.baseline_sha256));
  el("digestBox").append(fingerprint("本批候选", r.candidate_sha256));
  toggle(el("verify"), el("digestBox"), "查看完整 SHA-256", "收起批次摘要");
  const save = el("save");
  if (r.exportable) {
    save.disabled = false;
    save.addEventListener("click", () => download(token));
    if (typeof globalThis.renewPreview === "function") preview(r, token);
  } else save.textContent = "暂停下载";
  el("print").addEventListener("click", () => {if (token === revision) window.print();});
  const demo = base === "demo" || !uploadMode(sample);
  text("resultNote", (demo ? "含内置样例，仅供练习。" : "") + "本次仅在本机复核。不会替换旧文件或更新运行中的蜜罐。");
  show("waiting", false);
  show("output");
  text("live", title + "。" + lead + (r.minimization ? " " + minimizeDetail(r.minimization) : "") +
    (r.sensitivity ? " 少一张会怎样。" + sensitivityDetail(r.sensitivity) : ""));
  if (manual) el("verdict").focus();
}

for (const name of ["dragover", "drop"]) window.addEventListener(name, e => e.preventDefault());
fileHandlers("old", "chooseOld");
fileHandlers("new", "chooseNew");
fileHandlers("map", "chooseMap");
el("csvExample").addEventListener("click", () => example(true));
el("mapExample").addEventListener("click", () => example(false));
el("clear").addEventListener("click", clear);
el("demo").addEventListener("click", () => {reset(); changed(true);});
const showRules = toggle(el("minimizeToggle"), el("minimizeRules"), "列名范围", "收起范围");
function resetOptions() {
  showRules(false);
  el("minimize").checked = el("sensitivity").checked = false;
  text("minimizeNote", "");
  text("sensitivityNote", "");
}
el("base").addEventListener("change", () => {
  selected.old = null;
  text("minimizeNote", "");
  text("sensitivityNote", "");
  changed(true);
});
function selectSample() {
  selected.new = selected.map = null;
  processed = false;
  el("codeHelp").open = false;
  el("events").checked = false;
  resetOptions();
  const sample = el("sample").value;
  const pair = pairedSample(sample), remove = sample === "private";
  // These exercises share an event baseline, not the regular demo.
  // Never discard a selected local baseline to run the exercise.
  const switchBase = (pair || remove) && el("base").value === "demo";
  if (switchBase) el("base").value = "none";
  el("sensitivity").checked = pair;
  text("sensitivityNote", pair ? (switchBase ? "已切到首次建批并勾选，可取消勾选。" : "样例已自动勾选检查，可取消勾选。") : "");
  if (remove) {
    el("minimize").checked = true;
    text("minimizeNote", (switchBase ? "已切到首次建批并自动勾选。" : "练习已自动勾选。") +
      "取消勾选可查看额外列为何被拒绝。");
  }
  changed(true);
}
el("sample").addEventListener("change", selectSample);
el("tryMinimize").addEventListener("click", () => {
  el("sample").value = "private";
  selectSample();
  el("minimize").focus();
});
el("trySensitivity").addEventListener("click", () => {
  el("sample").value = "nine";
  selectSample();
  el("sensitivity").focus();
});
el("switchSample").addEventListener("click", () => {
  el("sample").value = el("sample").value === "nine" ? "twelve" : "nine";
  selectSample();
});
el("events").addEventListener("change", () => {
  resetOptions();
  changed();
});
for (const key of ["minimize", "sensitivity"]) {
  el(key).addEventListener("change", () => {
    text(key + "Note", "");
    changed(true);
  });
}
el("compare").addEventListener("click", () => compare(true));
el("variant").addEventListener("input", () => {
  el("variant").removeAttribute("aria-invalid");
  changed();
});
el("variant").addEventListener("keydown", e => {
  if (e.key === "Enter" && !e.repeat && !el("compare").disabled) compare(true);
});
window.addEventListener("pagehide", clear);

async function boot() {
  for (const control of document.querySelectorAll("button,select,input")) control.disabled = true;
  await startEngine(runtimeError);
  ready = true;
  reset();
  for (const control of document.querySelectorAll("button,select,input")) control.disabled = false;
  text("runtime", "仅本机处理");
  changed(true);
}
boot().catch(runtimeError);
