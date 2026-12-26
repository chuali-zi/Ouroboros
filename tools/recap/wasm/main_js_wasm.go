//go:build js && wasm

package main

import (
	"syscall/js"

	"github.com/chuali-zi/Ouroboros/tools/recap/evidence"
)

func main() {
	js.Global().Set("readEvidence", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) != 1 || args[0].Type() != js.TypeString {
			return `{"Error":"请选择快照文件。"}`
		}
		return evidence.Encode(args[0].String())
	}))
	select {}
}
