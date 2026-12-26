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

	"github.com/chuali-zi/Ouroboros/lab/internal/filing"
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

func run(ctx context.Context, reg *filing.Register, tasks []task, digest, product, runtime, model, path string) (err error) {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	s, e := offline.Start(ctx, offline.Options{Runtime: runtime, Model: model, Threads: 2})
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	enc := json.NewEncoder(f)
	h := metadata{design, s.ModelName, product, s.ModelHash, s.RuntimeHash, digest, len(tasks), 2, time.Now().UTC()}
	if e = enc.Encode(h); e != nil {
		return e
	}
	failures := 0
	for i := range tasks {
		t := &tasks[i]
		r := row{route: t.route}
		p, e := t.begin(reg)
		if e != nil {
			return e
		}
		for p.end == pending {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			c, e := p.next()
			if e != nil {
				return e
			}
			reply, problem := s.Choose(ctx, c.body)
			a := answer{c.sha, reply, problem != nil}
			if a.Failed {
				failures++
			}
			r.Steps = append(r.Steps, a)
			if e = p.apply(a); e != nil {
				return e
			}
		}
		got, e := t.judge(reg, r)
		if e != nil || got != p.result {
			return errors.New("invalid filing result")
		}
		if e = enc.Encode(r); e != nil {
			return e
		}
		if failures >= 3 {
			return errors.New("three technical failures")
		}
		if (i+1)%192 == 0 {
			fmt.Printf("%s %d/%d paths, %d failures\n", h.Model, i+1, len(tasks), failures)
		}
	}
	return nil
}

func launch(ctx context.Context) error {
	binary := flag.String("binary", "../bin/ouroboros", "trusted local product")
	scenario := flag.String("scenario", "fixtures/workshop-v4.json", "fixed scenario")
	runtime := flag.String("runtime", "", "trusted local llama-server binary")
	model := flag.String("model", "", "trusted local GGUF model")
	out := flag.String("out", "", "new local log")
	check := flag.Bool("check", false, "audit all projections and rehearsed endpoint types")
	report := flag.Bool("report", false, "verify/replay the given logs and rebuild the table")
	flag.Parse()
	active := *runtime != "" || *model != "" || *out != ""
	if (*report && (*check || active || flag.NArg() == 0)) || (*check && active) || (!*report && flag.NArg() != 0) || (!*check && !*report && (*runtime == "" || *model == "" || *out == "")) {
		return errors.New("select -check, -report files, or -runtime -model -out")
	}
	o := options{*binary, *scenario}
	facts, e := o.collect(ctx)
	if e != nil {
		return e
	}
	reg, e := filing.Load()
	if e != nil {
		return e
	}
	tasks, digest, e := plan(&reg, facts)
	if e != nil {
		return e
	}
	switch {
	case *check:
		// Rehearse every possible number of optional reads, with no inference.
		var rehearsal []result
		for _, t := range tasks {
			rehearsal = append(rehearsal, result{attachments: (t.Group - 1) % (budget + 1)})
		}
		meters, e := o.replay(ctx, tasks, rehearsal)
		if e != nil {
			return e
		}
		fmt.Printf("%d assignments, %d paths, %d planned prompts, SHA-256 %s\n", len(facts), len(tasks), len(tasks)*(budget*2-1), digest)
		for _, arm := range []string{"N", "F", "L"} {
			x := meters[arm]
			fmt.Printf("%s rehearsal: %d sessions, %d setup reads, %d material reads, %d distinct within visits, %d verified checks\n", arm, x.sessions, x.prepared, x.reads, x.distinct, x.checks)
		}
		return nil
	case *report:
		return render(ctx, o, &reg, tasks, digest, flag.Args())
	default:
		product, e := offline.Hash(*binary)
		if e != nil {
			return e
		}
		return run(ctx, &reg, tasks, digest, product, *runtime, *model, *out)
	}
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if e := launch(ctx); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
