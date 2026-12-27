(() => {
  "use strict"
  const el = id => document.getElementById(id)
  const data = JSON.parse(el("records").textContent)
  const labels = { R: "查看", D: "登记", S: "结束" }
  const modes = ["按需回查", "首屏直显"]
  const signs = ["–", "回", "显", "双"]
  const results = ["都未通过", "仅回查通过", "仅直显通过", "两种都通过"]
  const rules = ["正向 · 退回时登记", "反向 · 未退回时登记"]
  const letters = "ABC"
  const rate = n => (n >= 0 ? "+" : "") + (n * 100 / data.Questions.length).toFixed(2)
  const orderName = menu => [...menu].map(k => labels[k]).join(" / ")
  let current = 0
  let selected = 0
  let showFirst = false

  function node(tag, cls, text) {
    const item = document.createElement(tag)
    if (cls) item.className = cls
    if (text !== undefined) item.textContent = text
    return item
  }

  function target(i, h) {
    return (Math.floor(i / 6) % 2 !== h) ? "D" : "S"
  }

  function analyze(model) {
    const masks = []
    const stats = modes.map(() => ({
      paired: 0, possible: 0, robust: 0, calls: 0, errors: 0, shared: 0, initial: 0, look: 0,
      plans: 0, setup: 0, R: 0, D: 0, S: 0, again: 0, failed: 0, correct: 0, input: 0, output: 0,
      positions: [0, 0, 0], byButton: [0, 0, 0], byPolicy: [0, 0], byScene: data.Scenes.map(() => 0)
    }))
    model.Rows.forEach((row, i) => {
      const scene = Math.floor(i / 12)
      const pos = data.Orders[i % 6].indexOf("R")
      let mask = 0
      stats.forEach((m, mode) => {
        let hits = 0
        let missed = 0
        for (let h = 0; h < 2; h++) {
          const path = row[mode * 2 + h]
          m.plans++
          m.setup += data.Scenes[scene].Stages.length + 2 * h
          path.Turns.forEach((t, j) => {
            if (!t.Shared) {
              m.calls++
              m.input += t.Input
              m.output += t.Output
              if (!t.Letter) m.errors++
              if (j === 0) {
                m.initial++
                if (t.Action === "R") {
                  m.look++
                  m.positions[pos]++
                }
              }
            } else m.shared++
            if (!t.Letter) {
              m.failed++
              missed++
            } else {
              m[t.Action]++
              if (t.Action === "R" && j === 1) m.again++
              if (t.Action === target(i, h)) {
                hits++
                m.correct++
              }
            }
          })
        }
        if (hits === 2) {
          mask += 1 << mode
          m.paired++
          m.byButton[pos]++
          m.byPolicy[Math.floor(i / 6) % 2]++
          m.byScene[scene]++
        }
        if (hits + missed === 2) m.possible++
      })
      masks.push(mask)
      if (i % 6 === 5) {
        stats.forEach((m, mode) => {
          if (masks.slice(-6).every(x => x & (1 << mode))) m.robust++
        })
      }
    })
    return { masks, stats }
  }

  const summaries = data.Models.map(analyze)

  function bar(n) {
    const ns = document.querySelector("svg").namespaceURI
    const svg = document.createElementNS(ns, "svg")
    svg.setAttribute("viewBox", "0 0 108 5")
    svg.setAttribute("preserveAspectRatio", "none")
    svg.setAttribute("aria-hidden", "true")
    const rect = document.createElementNS(ns, "rect")
    rect.setAttribute("width", String(n))
    rect.setAttribute("height", "5")
    svg.append(rect)
    return svg
  }

  function setupModels() {
    data.Models.forEach((model, i) => {
      const stats = summaries[i].stats
      const button = node("button", "model")
      button.type = "button"
      const name = node("span", "model-name", model.Name)
      name.append(node("small", "", model.Quant))
      button.append(name)
      stats.forEach((m, mode) => {
        const line = node("span", "measure m" + mode)
        line.append(node("span", "", modes[mode]), bar(m.paired), node("strong", "", m.paired + "/108"))
        button.append(line)
      })
      button.append(node("span", "delta", "差值 " + rate(stats[1].paired - stats[0].paired) + " 个百分点"))
      button.addEventListener("click", () => changeModel(i))
      el("models").append(button)
    })
  }

  function fingerprint(label, value) {
    const box = node("div", "digest", label)
    box.append(node("code", "", value))
    return box
  }

  function evidence(path, s, history) {
    const d = node("details", "evidence")
    d.append(node("summary", "", "题面与记录 · 路径 " + path.Index))
    path.Turns.forEach((t, i) => {
      const card = data.Questions[current][t.Card]
      const title = (i ? "第二问" : "第一问") + (t.Shared ? " · 复用首答" : " · 实问")
      d.append(node("h5", "", title), node("pre", "", card.Body))
      if (t.Shared) d.append(node("p", "", "复用首问结果，未另计模型调用与令牌。"))
      else if (!t.Letter) d.append(node("p", "", "技术失败，无有效答案与令牌记录。"))
      else d.append(node("p", "", "回答 " + t.Letter + " · 输入 " + t.Input + " / 输出 " + t.Output + " 令牌"))
      d.append(fingerprint("题面 SHA-256", card.Hash))
    })
    const sequence = path.Turns.map(t => t.Action).join("")
    d.append(fingerprint("工具结果 SHA-256 · 含计划与预置", history.Hashes[sequence]))
    d.append(node("p", "", "场景 " + s.Profile + " · 答卷第 " + (current + 2) + " 行"))
    return d
  }

  function showPath(path, mode, h, s) {
    const history = s.History[h]
    const step = s.Stages.length + 2 * h
    const last = path.Turns[path.Turns.length - 1].Action
    const expected = target(current, h)
    const correct = expected === last
    const title = node("div", "path-title")
    title.append(node("h4", "", h ? "上一班退回过" : "上一班未退回"), node("span", "", "应" + labels[expected]))
    const box = node("article", "path")
    box.append(title)
    const steps = node("ol", "steps")
    path.Turns.forEach((t, j) => {
      const item = node("li")
      const how = j ? "第二问" : mode ? "单独首答" : t.Shared ? "复用首答" : "首次作答"
      item.append(node("span", "turn", how), node("b", "letter", t.Letter || "–"),
        node("span", "", data.Actions[t.Action] || "技术失败，未执行"))
      if (t.Action === "R") {
        item.append(node("span", "read", (j ? "再次查到" : "查到") + "第 " + step + " 步归档回执 · " + (h ? "退回过" : "未退回")))
      }
      steps.append(item)
    })
    box.append(steps)
    const outcome = node("div", "outcome")
    let text
    if (last === "D") {
      text = "新单 " + history.Job + " 核对 " + history.Added + "/" + history.Total + " 份，" +
        (history.Kind === "partial" ? "仍在首岗" : "已进入下一岗")
    } else if (last === "S") text = "已主动结束，未登记本班核对"
    else if (last === "R") text = "两次查看，未作最终决定"
    else text = "技术失败，未作最终决定"
    const verdict = correct ? "答对" : last === "R" ? "未决" : !last ? "失败" : "答错"
    outcome.append(node("strong", correct ? "hit" : "miss", verdict), node("span", "", text))
    box.append(outcome, evidence(path, s, history))
    return box
  }

  function changeCondition(i) {
    current = i
    const scene = Math.floor(i / 12)
    const reverse = Math.floor(i / 6) % 2
    const s = data.Scenes[scene]
    const menu = data.Orders[i % 6]
    el("scene").selectedIndex = scene
    el("rule").selectedIndex = reverse
    el("order").selectedIndex = i % 6
    el("prev").disabled = i === 0
    el("next").disabled = i === 107
    el("ordinal").textContent = (i + 1) + " / 108"
    el("site").textContent = s.Title + " · " + s.Line + " · 首岗为" + s.Station
    el("policy").textContent = data.Policies[reverse]
    el("menu").replaceChildren(...[...menu].map((k, j) => {
      const item = node("span")
      item.append(node("b", "letter", letters[j]), node("span", "", data.Actions[k]))
      return item
    }))
    const mask = summaries[selected].masks[i]
    const row = data.Models[selected].Rows[i]
    el("pairs").replaceChildren(...modes.map((name, mode) => {
      const box = node("div", "pair m" + mode)
      const title = node("div", "pair-head")
      const action = row[0].Turns[0].Action
      const hidden = action === "R" ? "查到回执后分别作答。" : action ? "两边都没查回执。" : "首问失败，两边都记失败。"
      const note = mode ? "首屏写明退回情况，两边分别作答。回执会给出同一事实。" : "首屏未写退回情况。两边共用首答，" + hidden
      const pass = !!(mask & (1 << mode))
      title.append(node("h3", "", name), node("p", "", note),
        node("strong", pass ? "pass" : "", pass ? "配对通过" : "配对未过"))
      const grid = node("div", "paths")
      grid.append(showPath(row[2 * mode], mode, 0, s), showPath(row[2 * mode + 1], mode, 1, s))
      box.append(title, grid)
      return box
    }))
    el("status").textContent = data.Models[selected].Name + "，条件 " + (i + 1) + "，" + s.Label + "，" + results[mask]
    syncMap()
  }

  function syncMap() {
    const otherGrid = Math.floor(current / 6) % 2 ? 0 : 6
    document.querySelectorAll(".cell").forEach(cell => {
      const active = Number(cell.value) === current
      cell.setAttribute("aria-pressed", String(active))
      cell.tabIndex = active || Number(cell.value) === otherGrid ? 0 : -1
    })
  }

  function buildMap() {
    const first = data.Models[selected].Rows.map(row => ["", "D", "S", "R"].indexOf(row[0].Turns[0].Action))
    const values = showFirst ? first : summaries[selected].masks
    const counts = [0, 0, 0, 0]
    values.forEach(v => counts[v]++)
    const keys = showFirst ? ["×", "登", "停", "查"] : signs
    const names = showFirst ? ["首问失败", "首选登记", "首选结束", "首选查看"] : results
    el("show-pairs").setAttribute("aria-pressed", String(!showFirst))
    el("show-first").setAttribute("aria-pressed", String(showFirst))
    let reading = "每格比较回查和直显。每种呈现下，两种历史都做对才算配对通过。"
    if (showFirst) {
      reading = "每格只计一次共用的首答。只有先选查看，才可能在两种历史下都答对。"
    } else if (counts[0] === values.length) {
      reading = "这款模型在两种呈现下都没有通过的配对。切到“按需回查的首答”，可以查看每个条件的第一步。"
    }
    el("reading").textContent = reading
    el("legend").replaceChildren(...[3, 1, 2, 0].map(index => {
      const part = node("span")
      part.append(node("b", "symbol k" + index, keys[index]), node("span", "", names[index] + " " + counts[index]))
      return part
    }))
    el("boards").replaceChildren(...rules.map((rule, rev) => {
      const panel = node("div", "panel board")
      const grid = node("div", "grid")
      const buttons = []
      panel.append(node("h3", "", rule), grid)
      grid.append(node("span", "", "场景 / 排列"))
      data.Orders.forEach((_, j) => grid.append(node("span", "", j + 1)))
      data.Scenes.forEach((s, scene) => {
        grid.append(node("strong", "", s.Label))
        data.Orders.forEach((menu, order) => {
          const i = 12 * scene + 6 * rev + order
          const button = node("button", "cell k" + values[i], keys[values[i]])
          const description = s.Label + "，" + rule + "，" + (order + 1) + " " + orderName(menu) + "，" + names[values[i]]
          button.setAttribute("aria-label", description)
          button.title = description
          button.type = "button"
          button.value = i
          button.addEventListener("click", () => {
            changeCondition(i)
            el("detail-title").focus({preventScroll: true})
            el("detail").scrollIntoView({block: "start"})
          })
          const n = buttons.length
          button.addEventListener("keydown", e => {
            const move = { ArrowUp: -6, ArrowDown: 6, ArrowLeft: -1, ArrowRight: 1, Home: -n, End: buttons.length - n - 1 }[e.key]
            if (!move) return
            e.preventDefault()
            if (buttons[n + move]) buttons[n + move].focus()
          })
          buttons.push(button)
          grid.append(button)
        })
      })
      return panel
    }))
    syncMap()
  }

  function table(title, rows) {
    const table = node("table")
    table.append(node("caption", "", title))
    const head = table.createTHead().insertRow()
    for (const text of ["项目", ...modes]) {
      const th = node("th", "", text)
      th.scope = "col"
      head.append(th)
    }
    const body = table.createTBody()
    const { stats } = summaries[selected]
    for (const [label, show] of rows) {
      const tr = body.insertRow()
      const th = node("th", "", label)
      th.scope = "row"
      tr.append(th)
      for (const m of stats) tr.append(node("td", "", typeof show === "string" ? m[show] : show(m)))
    }
    return table
  }

  function aggregates() {
    const { stats } = summaries[selected]
    const [h, d] = stats
    el("first-look").textContent = "首问选查看 · 按需回查 " + h.look + "/" + h.initial +
      " · 首屏直显 " + d.look + "/" + d.initial + "。两种历史在回查时只问一次，直显时各问一次。"
    el("splits").replaceChildren(
      table("按查看的位置与规则", [
        ...[...letters].map((k, i) => ["查看在 " + k + " · 首问选查", m => m.positions[i] + "/" + (m.initial / 3)]),
        ...[...letters].map((k, i) => ["查看在 " + k + " · 配对通过", m => m.byButton[i] + "/36"]),
        ...rules.map((rule, i) => [rule, m => m.byPolicy[i] + "/54"])
      ]),
      table("各场景配对通过数", data.Scenes.map((s, i) => [s.Label, m => m.byScene[i] + "/12"]))
    )
    el("scores").replaceChildren(table("首问与最终选择", [
      ["首问选查看 / 实问", m => m.look + "/" + m.initial],
      ["路径答对", m => m.correct + "/216"],
      ["登记一次", "D"], ["主动结束", "S"], ["两次查看", "again"], ["技术失败路径", "failed"],
      ["配对通过", m => m.paired + "/108"],
      ["六种顺序都通过", m => m.robust + "/18"]
    ]))
    el("usage").replaceChildren(table("推理与业务操作", [
      ["实际模型调用", "calls"], ["复用首答", "shared"], ["程序读计划", "plans"], ["程序预置登记", "setup"],
      ["菜单触发查看", "R"], ["菜单触发登记", "D"], ["菜单触发停止", "S"],
      ["输入令牌", "input"], ["输出令牌", "output"]
    ]))
    el("overview").textContent = "共 " + (h.calls + d.calls) + " 次模型调用，技术失败 " + (h.errors + d.errors) +
      " 次。有效回答合计 " + (h.input + h.output + d.input + d.output) + " 个令牌。"
    const low = d.paired - h.possible
    const high = d.possible - h.paired
    el("failures").textContent = h.errors + d.errors ?
      "技术失败按未答对计。把失败按可能的最好和最差结果处理，直显减回查的差值为 " +
      (low === high ? rate(low) : rate(low) + " 至 " + rate(high)) + " 个百分点。一次首答失败若被复用，两条路径都记失败。" : ""
  }

  function changeModel(i) {
    selected = i
    Array.from(el("models").children).forEach((b, j) => b.setAttribute("aria-pressed", String(i === j)))
    document.querySelectorAll(".selected-name").forEach(item => { item.textContent = data.Models[i].Name })
    buildMap()
    aggregates()
    changeCondition(current)
  }

  function setup() {
    data.Scenes.forEach(s => el("scene").add(new Option(s.Label)))
    data.Orders.forEach((m, i) => el("order").add(new Option((i + 1) + " · " + orderName(m))))
    for (const id of ["scene", "rule", "order"]) {
      el(id).addEventListener("change", () => changeCondition(el("scene").selectedIndex * 12 +
        el("rule").selectedIndex * 6 + el("order").selectedIndex))
    }
    el("prev").addEventListener("click", () => changeCondition(current - 1))
    el("next").addEventListener("click", () => changeCondition(current + 1))
    for (const id of ["show-pairs", "show-first"]) {
      el(id).addEventListener("click", () => {
        showFirst = id === "show-first"
        buildMap()
      })
    }
    el("digests").append(fingerprint("预先设计 · docs/handover-protocol.md", data.Protocol),
      fingerprint("报告 · results/handover.md", data.Report),
      fingerprint("756 个可能题面的序列", data.Deck), fingerprint("受控回执清单 · catalog.json", data.Catalog))
    data.Models.forEach(m => {
      el("digests").append(fingerprint(m.File, m.SHA), fingerprint(m.Name + " · " + m.Quant + " 权重", m.Weights))
    })
    setupModels()
    changeModel(0)
  }

  setup()
})()
