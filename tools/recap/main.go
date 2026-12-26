// Command recap writes a self-contained page for evidence review. It has no
// access to live services and embeds only a deterministic sample export.
package main

import (
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/chuali-zi/Ouroboros/internal/replay"
	"github.com/chuali-zi/Ouroboros/tools/internal/browser"
	"github.com/chuali-zi/Ouroboros/tools/recap/evidence"
)

//go:embed web/*
var assets embed.FS

func build(out string) error {
	sample, e := replay.Build()
	if e != nil {
		return e
	}
	b, e := json.Marshal(evidence.Export{Mode: "demo", Snapshot: sample.Frames[len(sample.Frames)-1]})
	if e != nil {
		return e
	}
	if _, e = evidence.Read(b); e != nil {
		return e
	}
	// A second, explicitly simulated short window retains the same
	// independent signals and cumulative totals as the complete example.
	short := sample.Frames[len(sample.Frames)-1]
	short.Limits.Events = 16
	short.Overwritten = uint64(len(short.Events) - short.Limits.Events)
	short.Events = short.Events[short.Overwritten:]
	partial, e := json.Marshal(evidence.Export{Mode: "demo", Snapshot: short})
	if e != nil {
		return e
	}
	if _, e = evidence.Read(partial); e != nil {
		return e
	}
	wasm, js, license, e := browser.Compile("./tools/recap/wasm")
	if e != nil {
		return e
	}
	page, e := browser.Bundle(assets, wasm, js, license, [][]byte{b, partial})
	if e != nil {
		return e
	}
	return browser.WriteNew(out, page)
}
func main() {
	out := flag.String("out", "recap.html", "new self-contained offline file")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if e := build(*out); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	fmt.Println("Offline review", *out)
}
