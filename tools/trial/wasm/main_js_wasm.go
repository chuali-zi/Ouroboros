//go:build js && wasm

package main

import (
	"encoding/json"
	"syscall/js"
	"time"

	"github.com/chuali-zi/Ouroboros/tools/trial/sandbox"
)

func reply(v any, e error) string {
	if e != nil {
		v = struct{ Error string }{e.Error()}
	}
	raw, e := json.Marshal(v)
	if e != nil {
		return `{"Error":"无法显示页面。"}`
	}
	return string(raw)
}

func main() {
	var current *sandbox.Room
	js.Global().Set("createRoom", js.FuncOf(func(_ js.Value, p []js.Value) any {
		if len(p) != 3 || p[0].Type() != js.TypeString || p[1].Type() != js.TypeNumber || p[2].Type() != js.TypeBoolean {
			return reply(nil, sandbox.ErrOperation)
		}
		r, e := sandbox.New([]byte(p[0].String()), p[1].Int(), p[2].Bool(), time.Now)
		if e != nil {
			return reply(nil, e)
		}
		current = r
		return reply(r.Screen(), nil)
	}))
	js.Global().Set("visitRoom", js.FuncOf(func(_ js.Value, p []js.Value) any {
		if current == nil || len(p) != 1 || p[0].Type() != js.TypeString {
			return reply(nil, sandbox.ErrOperation)
		}
		return reply(current.Apply(p[0].String()))
	}))
	js.Global().Set("roomExport", js.FuncOf(func(_ js.Value, p []js.Value) any {
		if current == nil || len(p) > 0 {
			return reply(nil, sandbox.ErrOperation)
		}
		b, e := current.Export()
		if e != nil {
			return reply(nil, e)
		}
		return string(b)
	}))
	select {}
}
