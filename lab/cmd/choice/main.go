package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/choice"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

type result struct {
	choice.Trial
	offline.Inference
	Action   string `json:"action"`
	Position int    `json:"position"`
	Duration int64  `json:"duration_ms"`
	Failed   bool   `json:"failed"`
}

func run(ctx context.Context) (err error) {
	bin := flag.String("binary", "../bin/ouroboros", "local trusted product")
	exe := flag.String("runtime", "", "local trusted llama-server executable")
	model := flag.String("model", "", "local trusted .gguf file")
	threads := flag.Int("threads", 2, "CPU workers")
	out := flag.String("out", "", "new JSON Lines file")
	check := flag.Bool("check", false, "verify the design and product data without a model")
	flag.Parse()
	ts, e := choice.Build(ctx, *bin)
	if e != nil {
		return e
	}
	fmt.Println("Validated", len(ts), "paired-design rows")
	if *check {
		return nil
	}
	if *out == "" || *exe == "" || *model == "" {
		return errors.New("runtime, model and out are required")
	}
	pHash, e := offline.Hash(*bin)
	if e != nil {
		return e
	}
	f, e := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	server, e := offline.Start(ctx, offline.Options{Runtime: *exe, Model: *model, Threads: *threads})
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, server.Close()) }()
	enc := json.NewEncoder(f)
	if e = enc.Encode(map[string]any{"design": "choice-v1", "model": server.ModelName, "weights_sha256": server.ModelHash, "runtime_sha256": server.RuntimeHash, "product_sha256": pHash, "rows": len(ts), "threads": *threads, "started": time.Now().UTC()}); e != nil {
		return e
	}
	var failed int
	for i, t := range ts {
		start := time.Now()
		obs, problem := server.Choose(ctx, t.Prompt)
		r := result{Trial: t, Inference: obs, Action: t.Action(obs.Choice), Position: t.Position(), Duration: time.Since(start).Milliseconds(), Failed: problem != nil}
		if e = enc.Encode(r); e != nil {
			return e
		}
		if problem != nil {
			failed++
			if failed >= 3 {
				return fmt.Errorf("three errors, last was %w", problem)
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if (i+1)%48 == 0 {
			fmt.Printf("%s %d/%d (%d errors)\n", server.ModelName, i+1, len(ts), failed)
		}
	}
	return nil
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if e := run(ctx); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
