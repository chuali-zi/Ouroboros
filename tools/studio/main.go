// Command studio creates a self-contained, offline scenario editor. Run from
// the repository root. It compiles the same scene rules to WebAssembly and
// embeds the matching Go runtime plus its BSD license. No server is started.
package main

import (
	"embed"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/tools/internal/artifact"
	"github.com/chuali-zi/Ouroboros/tools/internal/browser"
)

//go:embed web/*
var assets embed.FS

func assemble(wasm, js, notice []byte, presets [][]byte) ([]byte, error) {
	if len(presets) != 3 {
		return nil, errors.New("expected three templates")
	}
	for _, p := range presets {
		if _, e := scene.Compile(p); e != nil {
			return nil, e
		}
	}
	return browser.Bundle(assets, wasm, js, notice, presets)
}

func run(out string) error {
	var presets [][]byte
	names := []string{"workshop", "observatory", "reading-room"}
	for _, name := range names {
		b, e := os.ReadFile(filepath.Join("config", name+".json"))
		if e != nil {
			return e
		}
		presets = append(presets, b)
	}
	wasm, js, notice, e := browser.Compile("./tools/studio/wasm")
	if e != nil {
		return e
	}
	body, e := assemble(wasm, js, notice, presets)
	if e != nil {
		return e
	}
	if strings.EqualFold(filepath.Ext(out), ".zip") {
		readme, e := os.ReadFile(filepath.Join("docs", "scenarios.md"))
		if e != nil {
			return e
		}
		files := []artifact.File{artifact.Regular("README.md", readme), artifact.Regular("studio.html", body), artifact.Regular("Go-LICENSE.txt", notice)}
		for i, p := range presets {
			files = append(files, artifact.Regular("config/"+names[i]+".json", p))
		}
		body, e = artifact.Pack(files)
		if e != nil {
			return e
		}
	}
	return browser.WriteNew(out, body)
}
func main() {
	out := flag.String("out", "studio.html", "new offline HTML file or .zip including presets and instructions")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if e := run(*out); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	fmt.Println("Offline studio", *out)
}
