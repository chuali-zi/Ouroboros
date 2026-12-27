package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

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

type record struct {
	head     metadata
	rows     []result
	failures int
}

func validID(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func canonical(b []byte, dst any) bool {
	if json.Unmarshal(b, dst) != nil {
		return false
	}
	again, e := json.Marshal(dst)
	return e == nil && bytes.Equal(again, b)
}
func (h metadata) check(digest string) bool {
	if h.Design != design || h.Deck != digest || h.Paths != paths || h.Threads != 2 || h.Started.IsZero() || !validID(h.Product) || !validID(h.Weights) || !validID(h.Runtime) {
		return false
	}
	if h.Model == "" || len(h.Model) > 90 {
		return false
	}
	for _, c := range h.Model {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}
func decode(raw []byte, tasks []task, digest string, partial bool) (record, error) {
	var r record
	if len(raw) == 0 || raw[len(raw)-1] != '\n' || len(tasks) != paths {
		return r, errFlow
	}
	n := bytes.Count(raw, []byte("\n")) - 1
	if n <= 0 || n > paths || n%2 != 0 || partial != (n < paths) {
		return r, errors.New("expected the declared number of complete pairs")
	}
	lines := bytes.Split(raw, []byte("\n"))
	if !canonical(lines[0], &r.head) || !r.head.check(digest) {
		return r, errors.New("wrong log header")
	}
	for i, task := range tasks[:n] {
		var x row
		if !canonical(lines[i+1], &x) {
			return r, fmt.Errorf("invalid JSON at line %d", i+2)
		}
		v, e := task.judge(x)
		if e != nil {
			return r, fmt.Errorf("invalid path %d: %w", i+1, e)
		}
		r.rows = append(r.rows, v)
		if v.reason == "failed" {
			r.failures++
		}
	}
	if r.failures >= 3 {
		return r, errors.New("failure threshold exceeded")
	}
	return r, nil
}
func load(path string) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if e != nil || len(b) > 4<<20 {
		return nil, errors.New("invalid or oversized recording")
	}
	return b, nil
}

func capture(ctx context.Context, tasks []task, digest, product, runtime, model, out, prior string) (err error) {
	var b []byte
	var existing record
	if prior != "" {
		b, err = load(prior)
		if err != nil {
			return err
		}
		existing, err = decode(b, tasks, digest, true)
		if err != nil {
			return err
		}
	}
	s, err := offline.Start(ctx, offline.Options{Runtime: runtime, Model: model, Threads: 2})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	h := metadata{design, s.ModelName, product, s.ModelHash, s.RuntimeHash, digest, paths, 2, time.Now().UTC()}
	if !h.check(digest) {
		return errors.New("unrecognized inputs")
	}
	if prior != "" {
		h.Started = existing.head.Started
		if h != existing.head {
			return errors.New("resume inputs changed")
		}
	}
	f, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	dest := json.NewEncoder(f)
	if prior == "" {
		err = dest.Encode(h)
	} else {
		_, err = f.Write(b)
	}
	if err != nil {
		return err
	}
	failures := existing.failures
	for i := len(existing.rows); i < paths; i += 2 {
		var pair bytes.Buffer
		enc := json.NewEncoder(&pair)
		for _, t := range tasks[i : i+2] {
			x := row{route: t.route}
			for k, c := range t.cards {
				if err = ctx.Err(); err != nil {
					return err
				}
				reply, e := s.Choose(ctx, c.body)
				if err = ctx.Err(); err != nil {
					return err
				}
				a := answer{c.digest, reply, e != nil}
				ch, e := c.action(a)
				if e != nil {
					return e
				}
				x.Steps = append(x.Steps, a)
				if a.Failed {
					failures++
					if failures >= 3 {
						return errors.New("three technical failures")
					}
				}
				if ch != prefix[k] {
					break
				}
			}
			if _, e := t.judge(x); e != nil {
				return e
			}
			if err = enc.Encode(x); err != nil {
				return err
			}
		}
		if _, err = f.Write(pair.Bytes()); err != nil {
			return err
		}
		if (i+2)%96 == 0 {
			if err = f.Sync(); err != nil {
				return err
			}
			fmt.Printf("%s %d/%d paths, %d failures\n", h.Model, i+2, paths, failures)
		}
	}
	return nil
}

func launch(ctx context.Context) error {
	binary := flag.String("binary", "../bin/ouroboros", "trusted local service binary")
	runtime := flag.String("runtime", "", "trusted local llama-server executable")
	model := flag.String("model", "", "local GGUF file")
	out := flag.String("out", "", "new JSONL recording")
	prior := flag.String("resume-from", "", "verify and copy a local prefix ending at a pair boundary")
	check := flag.Bool("check", false, "audit all records and stopping rules without inference")
	report := flag.Bool("report", false, "verify and replay recordings, writing Markdown to stdout")
	flag.Parse()
	active := *runtime != "" || *model != "" || *out != "" || *prior != ""
	if *report && (*check || active || flag.NArg() == 0) || *check && active || !*report && flag.NArg() != 0 || !*report && !*check && (*model == "" || *out == "" || *runtime == "") {
		return errors.New("select -check, -report files, or -runtime -model -out")
	}
	o := service{*binary}
	facts, err := o.collect(ctx)
	if err != nil {
		return err
	}
	tasks, digest, err := schedule(facts)
	if err != nil {
		return err
	}
	if *check {
		fmt.Printf("%d matched roots, %d sampled, %d paths, %d planned prompts, SHA-256 %s\n", len(facts), selected, paths, paths*stages, digest)
		return rehearsal(ctx, o, tasks)
	}
	if *report {
		return render(ctx, o, tasks, digest, flag.Args())
	}
	sha, err := offline.Hash(*binary)
	if err != nil {
		return err
	}
	return capture(ctx, tasks, digest, sha, *runtime, *model, *out, *prior)
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := launch(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
