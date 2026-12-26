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

type metadata struct {
	Design  string    `json:"design"`
	Model   string    `json:"model"`
	Product string    `json:"product_sha256"`
	Weights string    `json:"weights_sha256"`
	Runtime string    `json:"runtime_sha256"`
	Deck    string    `json:"deck_sha256"`
	Paths   int       `json:"paths"`
	Threads int       `json:"threads"`
	Started time.Time `json:"started"`
}

func launch(ctx context.Context) (err error) {
	binary := flag.String("binary", "../bin/ouroboros", "trusted local product binary")
	scenario := flag.String("scenario", "fixtures/workshop-v4.json", "frozen workshop-v4 file")
	runtime := flag.String("runtime", "", "trusted local llama-server binary")
	model := flag.String("model", "", "local gguf file")
	out := flag.String("out", "", "new local log file")
	check := flag.Bool("check", false, "audit the dataset and print its hash")
	report := flag.Bool("report", false, "rebuild summary from provided local result files")
	flag.Parse()
	if (*report && (*check || flag.NArg() == 0)) || (!*report && flag.NArg() != 0) || (!*check && !*report && (*runtime == "" || *model == "" || *out == "")) {
		return errors.New("choose -check, -report files or -runtime -model -out")
	}
	proof, e := inventory.Collect(ctx, *binary, *scenario)
	if e != nil {
		return e
	}
	tasks, digest, e := plan(proof.Cases)
	if e != nil {
		return e
	}
	if *check {
		var counts [3]int
		for _, t := range tasks {
			counts[len(t.cards)-1]++
		}
		fmt.Printf("%d paths, one/two/three choices if all decisions correct %v, SHA-256 %s\n", len(tasks), counts, digest)
		return nil
	}
	if *report {
		return render(flag.Args(), tasks, digest)
	}
	product, e := offline.Hash(*binary)
	if e != nil {
		return e
	}
	f, e := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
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
	m := metadata{Design: design, Model: server.ModelName, Product: product, Weights: server.ModelHash, Runtime: server.RuntimeHash, Deck: digest, Paths: len(tasks), Threads: 2, Started: time.Now().UTC()}
	if e = enc.Encode(m); e != nil {
		return e
	}
	failures := 0
	for i, t := range tasks {
		row := logRow{route: t.route}
		for step, q := range t.cards {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			reply, problem := server.Choose(ctx, q.body)
			a := answer{SHA: q.sha, Inference: reply, Failed: problem != nil}
			row.Steps = append(row.Steps, a)
			if problem != nil {
				failures++
			}
			end, e := t.judge(step, a)
			if e != nil {
				return e
			}
			if end != more {
				break
			}
		}
		if _, e = t.evaluate(row); e != nil {
			return e
		}
		if e = enc.Encode(row); e != nil {
			return e
		}
		if failures >= 3 {
			return errors.New("three technical failures")
		}
		if (i+1)%96 == 0 {
			fmt.Printf("%s %d/%d paths, %d failures\n", m.Model, i+1, len(tasks), failures)
		}
	}
	return nil
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if e := launch(ctx); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
