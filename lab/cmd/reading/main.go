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

	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
	"github.com/chuali-zi/Ouroboros/lab/internal/reading"
)

type metadata struct {
	Design   string    `json:"design"`
	Model    string    `json:"model"`
	Product  string    `json:"product_sha256"`
	Weights  string    `json:"weights_sha256"`
	Runtime  string    `json:"runtime_sha256"`
	DeckHash string    `json:"deck_sha256"`
	Rows     int       `json:"rows"`
	Threads  int       `json:"threads"`
	Started  time.Time `json:"started"`
}

func run(ctx context.Context) (err error) {
	bin := flag.String("binary", "../bin/ouroboros", "local trusted product")
	fixture := flag.String("scenario", "fixtures/workshop-v2.json", "frozen profile")
	format := flag.String("report", "", "validate recorded files and produce md or csv")
	check := flag.Bool("check", false, "materialize cards without starting inference")
	exe := flag.String("runtime", "", "trusted local llama-server")
	weights := flag.String("model", "", "trusted local GGUF file")
	output := flag.String("out", "", "new log file")
	threads := flag.Int("threads", 2, "CPU threads")
	flag.Parse()
	p, e := reading.Start(*bin, *fixture)
	if e != nil {
		return e
	}
	deck, e := reading.Deck(ctx, p)
	if e = errors.Join(e, p.Close()); e != nil {
		return e
	}
	hash := reading.DeckHash(deck)
	fmt.Fprintln(os.Stderr, "deck", len(deck), hash)
	if *format != "" {
		return report(ctx, *bin, *fixture, *format, deck, flag.Args(), os.Stdout)
	}
	if *check {
		for i := 0; i < len(deck); i += 24 {
			x := deck[i]
			fmt.Printf("batch %d, hop %d, matched count %d\n", x.Batch, x.Hop, x.Count)
		}
		return nil
	}
	if *exe == "" || *weights == "" || *output == "" {
		return errors.New("provide -runtime, -model and -out")
	}
	product, e := offline.Hash(*bin)
	if e != nil {
		return e
	}
	f, e := os.OpenFile(*output, os.O_EXCL|os.O_WRONLY|os.O_CREATE, 0600)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	m, e := offline.Start(ctx, offline.Options{Runtime: *exe, Model: *weights, Threads: *threads})
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, m.Close()) }()
	enc := json.NewEncoder(f)
	if err := enc.Encode(metadata{reading.Design, m.ModelName, product, m.ModelHash, m.RuntimeHash, hash, len(deck), *threads, time.Now().UTC()}); err != nil {
		return err
	}
	failed := 0
	for i, c := range deck {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		r := reading.Ask(ctx, m, c)
		if e := enc.Encode(r); e != nil {
			return e
		}
		if err := r.Validate(c); err != nil {
			return err
		}
		if r.End() == "error" {
			failed++
		}
		if failed >= 3 {
			return errors.New("technical failure threshold reached")
		}
		if (i+1)%48 == 0 {
			fmt.Fprintf(os.Stderr, "%s %d/%d (%d errors)\n", m.ModelName, i+1, len(deck), failed)
		}
	}
	return f.Sync()
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
