//go:build js && wasm

package main

import (
	"bytes"
	"encoding/json"
	"syscall/js"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

type view struct {
	Source, Digest, CSV    string
	Count, Limit, Original int
	Rows                   []row
	Selected               *row
	Profile                []byte
}

var active *sweep

func compute(args []js.Value) any {
	active = nil
	const bad = `{"Error":"请选择有效且启用清点的场景 JSON，最多 32 KiB。"}`
	const limits = `{"Error":"请检查预算和最低目标。登记数不得超过步骤数。"}`
	if len(args) != 6 || args[0].Type() != js.TypeObject || !args[0].InstanceOf(js.Global().Get("Uint8Array")) || args[0].Length() > scene.MaxConfigBytes {
		return bad
	}
	b := make([]byte, args[0].Length())
	js.CopyBytesToGo(b, args[0])
	for _, v := range args[1:] {
		if v.Type() != js.TypeNumber || v.Float() != float64(v.Int()) {
			return limits
		}
	}
	o := options{format: "csv", limits: engine.Defaults(), rounds: args[1].Int(), roots: args[2].Int()}
	o.limits.Steps, o.limits.Writes, o.limits.Bytes = args[3].Int(), args[4].Int(), args[5].Int()
	if o.validate() != nil || o.roots < 1 {
		return limits
	}
	s, e := prepare(o, b)
	if e != nil {
		return bad
	}
	active = s
	return "{}"
}

func step(n int) string {
	const bad = `{"Error":"试算中断，请重新载入页面。"}`
	if active == nil {
		return bad
	}
	done, err := active.advance(n)
	if err != nil {
		active = nil
		return bad
	}
	if !done {
		raw, _ := json.Marshal(struct{ Done, Total int }{len(active.rows)*active.count + active.cursor, active.perMax * active.count})
		return string(raw)
	}
	r := active.report
	active = nil
	var csv bytes.Buffer
	if r.csv(&csv) != nil {
		return bad
	}
	v := view{Source: r.source, Count: r.count, Limit: r.limit, Original: r.original, Rows: r.rows, Selected: r.selected, Profile: r.profile, CSV: csv.String()}
	if v.Selected != nil {
		w, err := scene.Compile(v.Profile)
		if err != nil {
			return bad
		}
		v.Digest = w.ID()
	}
	out, _ := json.Marshal(v)
	return string(out)
}
func main() {
	js.Global().Set("planScenario", js.FuncOf(func(_ js.Value, args []js.Value) any { return compute(args) }))
	js.Global().Set("planStep", js.FuncOf(func(_ js.Value, args []js.Value) any {
		n := 4
		if len(args) == 1 && args[0].Type() == js.TypeNumber {
			n = max(1, min(32, args[0].Int()))
		}
		return step(n)
	}))
	js.Global().Set("planClear", js.FuncOf(func(_ js.Value, args []js.Value) any { active = nil; return nil }))
	select {}
}
