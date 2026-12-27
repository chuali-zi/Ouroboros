//go:build js && wasm

package main

import (
	"encoding/base64"
	"encoding/json"
	"syscall/js"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/tools/renew/desk"
)

var session *desk.Desk

func initDesk(_ js.Value, args []js.Value) any {
	session.Clear()
	session = nil
	if len(args) != 1 || !js.Global().Get("Array").Call("isArray", args[0]).Bool() || args[0].Length() != desk.Examples {
		return false
	}
	raw := make([][]byte, desk.Examples)
	for i := range raw {
		item := args[0].Index(i)
		if item.Type() != js.TypeString {
			return false
		}
		text := item.String()
		if len(text) > base64.StdEncoding.EncodedLen(desk.Limit) {
			return false
		}
		data, e := base64.StdEncoding.DecodeString(text)
		if e != nil {
			return false
		}
		raw[i] = data
	}
	d, e := desk.New(raw)
	if e != nil {
		return false
	}
	session = d
	return true
}

func view(v js.Value, n int) ([]byte, bool) {
	if v.Type() != js.TypeObject || !v.InstanceOf(js.Global().Get("Uint8Array")) || v.Length() > n {
		return nil, false
	}
	b := make([]byte, v.Length())
	return b, js.CopyBytesToGo(b, v) == len(b)
}

func failure(e error) string {
	raw, _ := json.Marshal(map[string]string{"error": e.Error()})
	return string(raw)
}

func compare(_ js.Value, a []js.Value) any {
	session.Clear()
	if session == nil || len(a) != 6 || a[0].Type() != js.TypeString || a[2].Type() != js.TypeString || a[4].Type() != js.TypeNumber || a[5].Type() != js.TypeBoolean {
		return failure(desk.ErrInput)
	}
	n := a[4].Float()
	if n < 0 || n > 9999 || float64(int(n)) != n {
		return failure(adapt.ErrOption)
	}
	old, ok := view(a[1], 600<<10)
	if !ok {
		return failure(desk.ErrInput)
	}
	defer clear(old)
	raw, ok := view(a[3], adapt.MaxBytes)
	if !ok {
		return failure(desk.ErrInput)
	}
	defer clear(raw)
	report, e := session.Compare(a[0].String(), old, a[2].String(), raw, int(n), a[5].Bool())
	if e != nil {
		return failure(e)
	}
	b, e := json.Marshal(map[string]any{"report": report})
	if e != nil {
		session.Clear()
		return failure(desk.ErrInput)
	}
	return string(b)
}

func preview(_ js.Value, args []js.Value) any {
	if len(args) != 1 || args[0].Type() != js.TypeNumber {
		return failure(desk.ErrPreview)
	}
	v := args[0].Float()
	if v < 1 || v > adapt.MaxFlows || float64(int(v)) != v {
		return failure(desk.ErrPreview)
	}
	p, e := session.Preview(int(v))
	if e != nil {
		return failure(e)
	}
	raw, e := json.Marshal(map[string]any{"preview": p})
	if e != nil {
		return failure(desk.ErrPreview)
	}
	return string(raw)
}

func main() {
	g := js.Global()
	g.Set("renewInit", js.FuncOf(initDesk))
	g.Set("renewCompare", js.FuncOf(compare))
	g.Set("renewPreview", js.FuncOf(preview))
	g.Set("renewClear", js.FuncOf(func(js.Value, []js.Value) any { session.Clear(); return nil }))
	g.Set("renewZip", js.FuncOf(func(js.Value, []js.Value) any {
		b := session.ZIP()
		array := g.Get("Uint8Array").New(len(b))
		js.CopyBytesToJS(array, b)
		return array
	}))
	select {}
}
