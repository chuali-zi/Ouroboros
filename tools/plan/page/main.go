// Command page bundles the scenario planner for local use in a browser.
package main

import (
	"embed"
	"flag"
	"fmt"
	"os"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/tools/internal/browser"
)

//go:embed web/*
var assets embed.FS

func build(out string) error {
	if _, e := scene.Compile(config.Workshop); e != nil {
		return e
	}
	wasm, js, license, e := browser.Compile("./tools/plan")
	if e != nil {
		return e
	}
	page, e := browser.Bundle(assets, wasm, js, license, [][]byte{config.Workshop})
	if e != nil {
		return e
	}
	return browser.WriteNew(out, page)
}
func main() {
	out := flag.String("out", "plan.html", "new offline budget planner file")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if e := build(*out); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	fmt.Println("Offline planner", *out)
}
