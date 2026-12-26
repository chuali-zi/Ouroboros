//go:build js && wasm

package main

import (
	"syscall/js"

	"github.com/chuali-zi/Ouroboros/tools/studio/preview"
)

func main() {
	js.Global().Set("previewScene", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) != 5 || args[0].Type() != js.TypeString || args[1].Type() != js.TypeNumber || args[2].Type() != js.TypeNumber || args[3].Type() != js.TypeString || args[4].Type() != js.TypeBoolean {
			return `{"Error":"invalid parameters"}`
		}
		return preview.Encode(args[0].String(), args[1].Int(), args[2].Int(), args[3].String(), args[4].Bool())
	}))
	select {}
}
