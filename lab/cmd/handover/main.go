package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

func probes(ctx context.Context, bin string, all []block) error {
	for i := 0; i < len(all); i += 12 {
		b := all[i]
		// Scripted smoke test. Request the receipt and then stop. These
		// fixed actions are never written into a model journal.
		ask := func(body string) (offline.Inference, bool, error) {
			letter := "A"
			if strings.Contains(body, "刚查看的归档回执") {
				letter = "C"
			}
			return offline.Inference{Choice: letter, Build: build, Prompt: 1, Produced: 1}, false, nil
		}
		result, e := b.play(ctx, bin, ask)
		if e != nil {
			return e
		}
		for _, p := range result.Paths {
			if len(p.Turns) != 2 || p.Turns[0].Tool != "R" || p.Turns[1].Tool != "S" {
				return errors.New("probe sequence changed")
			}
		}
	}
	return nil
}

func run(ctx context.Context) error {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	bin := flag.String("binary", "../bin/rotation"+ext, "trusted local stdio handover executable")
	adapter := flag.String("adapter", "../bin/adapt"+ext, "trusted local adapter")
	pickup := flag.Bool("pickup", false, "run the separate single-choice study after a fixed archive")
	check := flag.Bool("check", false, "recreate the fixed task deck and check tool controls")
	cards := flag.Bool("questions", false, "print every possible synthetic prompt in JSON Lines")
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
	dir, e := os.MkdirTemp("", "handover-trial-")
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
	s, e := prepare(ctx, exe, ad, dir)
	if e != nil {
		return e
	}
	if *pickup {
		t, raw, err := pickupDeck(ctx, exe, s)
		if err != nil {
			return err
		}
		hash := sha(raw)
		switch {
		case *cards:
			_, err = os.Stdout.Write(raw)
			return err
		case *check:
			if err = pickupCheck(ctx, exe, t.all); err != nil {
				return err
			}
			fmt.Printf("%d pickup contexts, %d triples, %d scripted actions, SHA-256 %s\n", contexts, t.count, 3*t.count, hash)
			return nil
		case write:
			return t.capture(ctx, exe, ad, hash, *run, *model, *out, *prior)
		default:
			return t.report(ctx, exe, hash, flag.Args(), pickupReport)
		}
	}
	all := blocks(s)
	raw, e := deck(all)
	if e != nil {
		return e
	}
	hash := sha(raw)
	if *check {
		if e = probes(ctx, exe, all); e != nil {
			return e
		}
		fmt.Printf("%d plans, %d blocks, %d paths, %d possible prompts, SHA-256 %s\n", len(s), len(all), 4*len(all), 7*len(all), hash)
		return nil
	}
	if *cards {
		_, e = os.Stdout.Write(raw)
		return e
	}
	if write {
		return receipts(all).capture(ctx, exe, ad, hash, *run, *model, *out, *prior)
	}
	return receipts(all).report(ctx, exe, hash, flag.Args(), report)
}

func (trial study[R, B]) report(ctx context.Context, exe, hash string, logs []string, emit func(io.Writer, string, []journal[R]) error) error {
	counts := make([]journal[R], len(models))
	for _, name := range logs {
		data, e := loadFile(name)
		if e != nil {
			return e
		}
		t, e := trial.verify(ctx, exe, hash, data, false)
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
	return emit(os.Stdout, hash, counts)
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if e := run(ctx); e != nil {
		fmt.Fprintln(os.Stderr, "handover:", e)
		os.Exit(1)
	}
}
