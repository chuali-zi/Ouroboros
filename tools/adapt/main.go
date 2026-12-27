// Command adapt bundles the offline UI. Only the approved synthetic examples
// below can enter a page. A locally modified sample is never silently shipped.
package main

import (
	"crypto/sha256"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/tools/internal/browser"
)

//go:embed web/*
var assets embed.FS

var public = []struct{ file, sum string }{
	{"mine-drainage.csv", "daa00d6f27f44a0d904a092e45027824a970bbd84a269f7860faf3a8ae39cb23"},
	{"mine-haulage.csv", "66d8da985d30739882588803f5cae9d554753d2cd418ba06c832437776510efc"},
	{"warehouse.csv", "b40126c4e8d19b15dd7186738f0ba88a718a53961e2991fc3b469ca25e6b06da"},
	{"factory.csv", "9d25e9ff6357b7aaedc5a44fbf7630d0abf084c1b5e37a2756dffa33c62a9453"},
	{"equipment.json", "99fb756bbbea886007f87b72d9de1f1a577d75e83c2a17cd2dd38b85ec7197c8"},
	{"mine-fields.json", "5854b47dfa2832b4d1cfee968b915e81ac5a02440736923daa0f2b209643dcac"},
	{"mixed-fields.json", "81d23425493681b870d45d694afbcb8daa1f8e2711e31410418cdc5383939d8e"},
	{"mine-branches.csv", "4667afa6cef8f4cf37de7e6ab2f38e635574e835ccc53abcb8304debd58e6e29"},
}

func inputs(dir fs.FS) ([][]byte, error) {
	var all [][]byte
	for _, p := range public {
		raw, e := fs.ReadFile(dir, p.file)
		if e != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != p.sum {
			return nil, errors.New("public examples changed; refusing to bundle local data")
		}
		_, e = adapt.AnalyzeAll(raw, "auto")
		if (p.file == "mixed-fields.json" && e != adapt.ErrMixed) || (p.file != "mixed-fields.json" && e != nil) {
			return nil, errors.New("example status changed")
		}
		all = append(all, raw)
	}
	return all, nil
}

func build(out string) error {
	data, e := inputs(os.DirFS("examples/adapt"))
	if e != nil {
		return e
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
