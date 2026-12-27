// Command cycles builds a standalone local review page or writes a
// de-identified Markdown summary from a console export to stdout.
package main

import (
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/replay"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/tools/cycles/audit"
	"github.com/chuali-zi/Ouroboros/tools/internal/browser"
	"github.com/chuali-zi/Ouroboros/tools/recap/evidence"
)

//go:embed web/*
var assets embed.FS

func samples() ([][]byte, error) {
	ex, err := replay.Build()
	if err != nil {
		return nil, err
	}
	s := ex.Frames[len(ex.Frames)-1]
	var items [][]byte
	// Keep the beginning of session 3 only in the shorter example.
	for _, n := range []int{s.Limits.Events, 24} {
		v := s
		v.Limits.Events = n
		v.Overwritten = uint64(max(0, len(s.Events)-n))
		v.Events = s.Events[v.Overwritten:]
		raw, e := json.Marshal(evidence.Export{Mode: "demo", Snapshot: v})
		if e != nil {
			return nil, e
		}
		if _, e = audit.Read(raw, config.Workshop); e != nil {
			return nil, e
		}
		items = append(items, raw)
	}
	for _, stop := range []string{audit.Clear, audit.WriteLimit, audit.RoundLimit} {
		demo, err := deepSample(stop)
		if err != nil {
			return nil, err
		}
		items = append(items, demo)
	}
	return append(items, deepRules), nil
}
func build(out string) error {
	data, err := samples()
	if err != nil {
		return err
	}
	wasm, js, license, err := browser.Compile("./tools/cycles/wasm")
	if err != nil {
		return err
	}
	page, err := browser.Bundle(assets, wasm, js, license, data)
	if err != nil {
		return err
	}
	return browser.WriteNew(out, page)
}

func limited(file string, size int, bad error) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, bad
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > int64(size) {
		return nil, bad
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(size)+1))
	if err != nil || len(b) > size {
		return nil, bad
	}
	return b, nil
}
func run(snapshot, scenario, out string, stdout io.Writer) error {
	if snapshot == "" {
		if scenario != "" {
			return errors.New("-scenario requires -snapshot")
		}
		if out == "" {
			out = "cycles.html"
		}
		if err := build(out); err != nil {
			return err
		}
		_, err := fmt.Fprintln(stdout, "Offline review", out)
		return err
	}
	if out != "" {
		return errors.New("-out builds the page only. Use stdout to save the summary")
	}
	b, err := limited(snapshot, evidence.MaxSize, evidence.ErrInput)
	if err != nil {
		return err
	}
	rules := config.Workshop
	if scenario != "" {
		rules, err = limited(scenario, scene.MaxConfigBytes, audit.ErrProfile)
		if err != nil {
			return err
		}
	}
	r, err := audit.Read(b, rules)
	if err != nil {
		return err
	}
	_, err = io.WriteString(stdout, r.Text())
	return err
}

func main() {
	out := flag.String("out", "", "new standalone offline file (default cycles.html)")
	snapshot := flag.String("snapshot", "", "read a local console or trial JSON file and print an aggregate Markdown summary instead")
	profile := flag.String("scenario", "", "original scene JSON for -snapshot (default workshop)")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*snapshot, *profile, *out, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
