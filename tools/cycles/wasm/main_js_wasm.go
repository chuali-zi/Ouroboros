//go:build js && wasm

package main

import (
	"encoding/json"
	"syscall/js"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/tools/cycles/audit"
	"github.com/chuali-zi/Ouroboros/tools/recap/evidence"
)

func read(v js.Value, limit int) []byte {
	if v.Type() != js.TypeObject || !v.InstanceOf(js.Global().Get("Uint8Array")) || v.Length() > limit {
		return nil
	}
	b := make([]byte, v.Length())
	js.CopyBytesToGo(b, v)
	return b
}
func reply(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func main() {
	js.Global().Set("readCycles", js.FuncOf(func(_ js.Value, a []js.Value) any {
		if len(a) < 1 || len(a) > 2 {
			return reply(map[string]string{"Error": evidence.ErrInput.Error()})
		}
		sceneBytes := config.Workshop
		if len(a) == 2 {
			sceneBytes = read(a[1], scene.MaxConfigBytes)
		}
		r, err := audit.Read(read(a[0], evidence.MaxSize), sceneBytes)
		if err != nil {
			return reply(map[string]string{"Error": err.Error()})
		}
		return reply(struct {
			audit.Report
			Summary string
		}{r, r.Text()})
	}))
	select {}
}
