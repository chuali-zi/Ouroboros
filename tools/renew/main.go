// Command renew builds the offline batch comparison workspace.
package main

import (
	"embed"
	"flag"
	"fmt"
	"os"

	"github.com/chuali-zi/Ouroboros/tools/internal/browser"
	"github.com/chuali-zi/Ouroboros/tools/renew/desk"
)

//go:embed web/*
var assets embed.FS

func build(path string) error {
	all, e := desk.Load(os.DirFS("examples"))
	if e != nil {
		return e
	}
	if _, e = desk.New(all); e != nil {
		return e
	}
	bin, js, notice, e := browser.Compile("./tools/renew/wasm")
	if e != nil {
		return e
	}
	page, e := browser.Bundle(assets, bin, js, notice, all)
	if e != nil {
		return e
	}
	return browser.WriteNew(path, page)
}

func main() {
	path := flag.String("out", "renew.html", "new offline comparison desk")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if e := build(*path); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	fmt.Println("Offline batch comparison desk created")
}
