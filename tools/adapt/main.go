// Command adapt bundles the offline UI. Only the approved synthetic examples
// from the sample catalog can enter a page. A locally modified sample is never silently shipped.
package main

import (
	"embed"
	"flag"
	"fmt"
	"os"

	"github.com/chuali-zi/Ouroboros/tools/internal/browser"
	"github.com/chuali-zi/Ouroboros/tools/internal/samples"
)

//go:embed web/*
var assets embed.FS

func build(out string) error {
	items, e := samples.Load(os.DirFS("examples/adapt"))
	if e != nil {
		return e
	}
	var data [][]byte
	for _, item := range items {
		data = append(data, item.Data)
	}
	bin, js, notice, e := browser.Compile("./tools/adapt/wasm")
	if e != nil {
		return e
	}
	page, e := browser.Bundle(assets, bin, js, notice, data)
	if e != nil {
		return e
	}
	return browser.WriteNew(out, page)
}

func main() {
	out := flag.String("out", "adapt.html", "new offline adaptation workspace")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if e := build(*out); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	fmt.Println("Offline adaptation workspace created")
}
