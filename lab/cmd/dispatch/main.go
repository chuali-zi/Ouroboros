package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
)

func bit(on bool) int {
	if on {
		return 1
	}
	return 0
}

func run(ctx context.Context) error {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	bin := flag.String("binary", "../bin/observe"+ext, "trusted local stdio handover executable")
	adapter := flag.String("adapter", "../bin/adapt"+ext, "trusted local adapter")
	check := flag.Bool("check", false, "recreate the fixed task deck and check tool controls")
	cards := flag.Bool("questions", false, "print grammar and all start cards in JSON Lines")
	restate := flag.Bool("report", false, "replay three choice files and print the report")
	run := flag.String("runtime", "", "local pinned llama-server")
	model := flag.String("model", "", "one of three pinned GGUF files")
	out := flag.String("out", "", "new local journal")
	prior := flag.String("resume", "", "existing incomplete journal, never overwritten")
	flag.Parse()
	write := *run != "" || *model != "" || *out != "" || *prior != ""
	if bit(*check)+bit(*cards)+bit(*restate)+bit(write) != 1 || *restate && flag.NArg() != len(models) || !*restate && flag.NArg() != 0 ||
		write && (*run == "" || *model == "" || *out == "") {
		return errors.New("select -check, -questions, -report LOGS, or -runtime -model -out")
	}
	dir, e := os.MkdirTemp("", "dispatch-trial-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	exe, e := filepath.Abs(*bin)
	if e != nil {
		return e
	}
	ad, e := filepath.Abs(*adapter)
	if e != nil {
		return e
	}
	s, e := prepare(ctx, ad, dir)
	if e != nil {
		return e
	}
	all := blocks(s)
	raw, e := deck(ctx, exe, all)
	if e != nil {
		return e
	}
	hash := sha(raw)
	if *check {
		if e = probes(ctx, exe, all); e != nil {
			return e
		}
		fmt.Printf("%d plans, %d triples, %d initial prompts and grammar, SHA-256 %s\n", len(s), len(all), 3*len(all), hash)
		return nil
	}
	if *cards {
		_, e = os.Stdout.Write(raw)
		return e
	}
	if write {
		return capture(ctx, exe, ad, all, hash, *run, *model, *out, *prior)
	}
	counts := make([]recording, len(models))
	for _, name := range flag.Args() {
		data, e := loadFile(name)
		if e != nil {
			return e
		}
		t, e := verify(ctx, exe, all, hash, data, false)
		if e != nil {
			return e
		}
		for i, m := range models {
			if t.info.Model == m.name {
				if len(counts[i].data) > 0 {
					return errors.New("duplicate model")
				}
				counts[i] = t
			}
		}
	}
	return report(os.Stdout, hash, counts)
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if e := run(ctx); e != nil {
		fmt.Fprintln(os.Stderr, "dispatch:", e)
		os.Exit(1)
	}
}
