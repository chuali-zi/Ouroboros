// Command trial builds a single local HTML file with two isolated in-memory
// workspaces and an observer. The same site handler is used as in serve.
package main

import (
	"embed"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/chuali-zi/Ouroboros/tools/internal/browser"
	"github.com/chuali-zi/Ouroboros/tools/trial/sandbox"
)

//go:embed web/*
var assets embed.FS

func run(out string) error {
	var templates [][]byte
	for i, name := range []string{"workshop", "observatory", "reading-room"} {
		b, e := os.ReadFile(filepath.Join("config", name+".json"))
		if e != nil {
			return e
		}
		entry := 1
		if i == 0 {
			entry = 2
		}
		if _, e = sandbox.New(b, entry, i == 2, time.Now); e != nil {
			return e
		}
		templates = append(templates, b)
	}
	wasm, js, license, e := browser.Compile("./tools/trial/wasm")
	if e != nil {
		return e
	}
	body, e := browser.Bundle(assets, wasm, js, license, templates)
	if e != nil {
		return e
	}
	return browser.WriteNew(out, body)
}

func main() {
	out := flag.String("out", "Ouroboros.html", "new self-contained trial HTML file")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if e := run(*out); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	fmt.Println("Offline trial", *out)
}
