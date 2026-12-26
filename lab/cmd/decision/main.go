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

	"github.com/chuali-zi/Ouroboros/lab/internal/inventory"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

const design = "decision-v1"

type metadata struct {
	Design  string    `json:"design"`
	Model   string    `json:"model"`
	Product string    `json:"product_sha256"`
	Weights string    `json:"weights_sha256"`
	Runtime string    `json:"runtime_sha256"`
	Deck    string    `json:"deck_sha256"`
	Rows    int       `json:"rows"`
	Threads int       `json:"threads"`
	Started time.Time `json:"started"`
}

type record struct {
	card
	offline.Inference
	Failed bool `json:"failed"`
}

func run(ctx context.Context) (err error) {
	bin := flag.String("binary", "../bin/ouroboros", "trusted local product binary")
	scenario := flag.String("scenario", "fixtures/workshop-v4.json", "frozen workshop-v4 configuration")
	runtime := flag.String("runtime", "", "trusted local llama-server")
	model := flag.String("model", "", "local gguf file")
	out := flag.String("out", "", "new JSON Lines file for a local run")
	check := flag.Bool("check", false, "audit the product and print the deck hash without a model")
	report := flag.Bool("report", false, "rebuild the report from run files passed as positional arguments")
	flag.Parse()
	if flag.NArg() > 0 != *report || *check && *report || !*report && !*check && (*out == "" || *runtime == "" || *model == "") {
		return errors.New("choose -check, -report with files, or -model -runtime -out")
	}
	proof, e := inventory.Collect(ctx, *bin, *scenario)
	if e != nil {
		return e
	}
	cards, hash, e := deck(proof.Cases)
	if e != nil {
		return e
	}
	if *check {
		fmt.Printf("%d cards, SHA-256 %s\n", len(cards), hash)
		return nil
	}
	if *report {
		return render(flag.Args(), cards, hash)
	}
	product, e := offline.Hash(*bin)
	if e != nil {
		return e
	}
	f, e := os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	server, e := offline.Start(ctx, offline.Options{Runtime: *runtime, Model: *model, Threads: 2})
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, server.Close()) }()
	enc := json.NewEncoder(f)
	meta := metadata{Design: design, Model: server.ModelName, Weights: server.ModelHash, Runtime: server.RuntimeHash, Product: product, Deck: hash, Rows: len(cards), Threads: 2, Started: time.Now().UTC()}
	if e = enc.Encode(meta); e != nil {
		return e
	}
	failures := 0
	for i, q := range cards {
		x, problem := server.Choose(ctx, q.Text)
		if e = enc.Encode(record{q, x, problem != nil}); e != nil {
			return e
		}
		if problem != nil {
			failures++
			if failures >= 3 {
				return fmt.Errorf("three technical failures: %w", problem)
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if (i+1)%96 == 0 {
			fmt.Printf("%s %d/%d (%d errors)\n", server.ModelName, i+1, len(cards), failures)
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
