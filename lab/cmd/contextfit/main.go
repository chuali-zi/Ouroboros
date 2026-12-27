package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

type header struct {
	Design  string    `json:"design"`
	Model   string    `json:"model"`
	Weights string    `json:"weights_sha256"`
	Runtime string    `json:"runtime_sha256"`
	Adapter string    `json:"adapter_sha256"`
	Deck    string    `json:"deck_sha256"`
	Total   int       `json:"questions"`
	Threads int       `json:"threads"`
	Started time.Time `json:"started"`
}

var models = []struct{ name, hash string }{
	{"Qwen3-0.6B-Q8_0.gguf", "9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031"},
	{"Qwen3-1.7B-Q8_0.gguf", "061b54daade076b5d3362dac252678d17da8c68f07560be70818cace6590cb1a"},
	{"qwen2.5-1.5b-instruct-q4_k_m.gguf", "6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e"},
}

const runtimeID = "39e2a9e1c86f2ded3ec28cd4ae7c76e143491e6ba351a58c7be7d576a4262119"
const adapterID = "ddd93e4f34bf74902ca72ee95a4358deb39e1ec01952dcfe49ed073a831a8447"
const build = "b13718-5595b906d"

type row struct {
	ID     int    `json:"id"`
	Digest string `json:"prompt_sha256"`
	offline.Inference
	Failed bool `json:"failed"`
}
type recording struct {
	head header
	rows []row
	sum  string
}

func (h header) valid(digest string) bool {
	if h.Design != design || h.Runtime != runtimeID || h.Adapter != adapterID || h.Deck != digest || h.Total != total || h.Threads != 2 || h.Started.IsZero() {
		return false
	}
	for _, m := range models {
		if h.Model == m.name && h.Weights == m.hash {
			return true
		}
	}
	return false
}
func (r row) valid(i int, q question) bool {
	if r.ID != i+1 || r.Digest != sha([]byte(q.Body)) {
		return false
	}
	if r.Failed {
		return r.Inference == (offline.Inference{})
	}
	return r.Build == build && q.answer(r.Choice) != "" && r.Prompt > 0 && r.Prompt < 2048 && r.Produced > 0 && r.Produced <= 5
}

func canonical(line []byte, x any) bool {
	if json.Unmarshal(line, x) != nil {
		return false
	}
	again, e := json.Marshal(x)
	return e == nil && bytes.Equal(again, line)
}
func decode(raw []byte, qs []question, digest string, partial bool) (recording, error) {
	var t recording
	lines := bytes.Split(raw, []byte{'\n'})
	n := len(lines) - 2
	if len(qs) != total || n < 0 || n > total || partial != (n < total) || len(lines[len(lines)-1]) != 0 || !canonical(lines[0], &t.head) || !t.head.valid(digest) {
		return recording{}, errors.New("record count or collection inputs changed")
	}
	failures := 0
	for i, q := range qs[:n] {
		var r row
		if !canonical(lines[i+1], &r) || !r.valid(i, q) {
			return recording{}, fmt.Errorf("unrecognized result at position %d", i+1)
		}
		if r.Failed {
			failures++
		}
		if failures >= 3 {
			return recording{}, errors.New("failure threshold reached")
		}
		t.rows = append(t.rows, r)
	}
	t.sum = sha(raw)
	return t, nil
}
func read(path string) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if e != nil || len(b) > 1<<20 {
		return nil, errors.New("recording exceeds 1 MiB")
	}
	return b, nil
}

func capture(ctx context.Context, qs []question, digest string, adapter, runtime, model, out, prior string) (err error) {
	ad, e := offline.Hash(adapter)
	if e != nil || ad != adapterID {
		return errors.New("new data collection requires the original pinned adapter")
	}
	s, e := offline.Start(ctx, offline.Options{Runtime: runtime, Model: model, Threads: 2})
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	h := header{design, s.ModelName, s.ModelHash, s.RuntimeHash, ad, digest, total, 2, time.Now().UTC()}
	if !h.valid(digest) {
		return errors.New("model or runtime differs from protocol")
	}
	var existing []byte
	start, failures := 0, 0
	if prior != "" {
		existing, e = read(prior)
		if e != nil {
			return e
		}
		t, e := decode(existing, qs, digest, true)
		if e != nil {
			return e
		}
		h.Started = t.head.Started
		if h != t.head {
			return errors.New("cannot combine different collection inputs")
		}
		start = len(t.rows)
		for _, x := range t.rows {
			if x.Failed {
				failures++
			}
		}
	}
	f, e := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	write := json.NewEncoder(f)
	if prior == "" {
		e = write.Encode(h)
	} else {
		_, e = f.Write(existing)
	}
	if e != nil {
		return e
	}
	for i := start; i < len(qs); i++ {
		q := qs[i]
		a, e := s.Choose(ctx, q.Body)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		x := row{i + 1, sha([]byte(q.Body)), a, false}
		if e != nil {
			x.Inference = offline.Inference{}
			x.Failed = true
			failures++
		}
		if failures >= 3 || !x.valid(i, q) {
			return errors.New("invalid response or three technical failures")
		}
		if e = write.Encode(x); e != nil {
			return e
		}
		if (i+1)%42 == 0 {
			if e = f.Sync(); e != nil {
				return e
			}
			fmt.Printf("%s %d/%d questions, %d failures\n", h.Model, i+1, total, failures)
		}
	}
	return nil
}

func run(ctx context.Context) error {
	adapter := flag.String("adapter", "../bin/adapt", "local trusted adapter")
	runtime := flag.String("runtime", "", "trusted local llama-server")
	model := flag.String("model", "", "locked local weights file")
	out := flag.String("out", "", "new recording")
	prior := flag.String("resume-from", "", "verified incomplete recording")
	check := flag.Bool("check", false, "confirm the synthetic sources and question count")
	cards := flag.Bool("questions", false, "show the synthetic task deck as JSON Lines")
	report := flag.Bool("report", false, "score three recordings offline")
	flag.Parse()
	collectData := *out != "" || *runtime != "" || *model != "" || *prior != ""
	n := 0
	for _, b := range []bool{*check, *cards, *report, collectData} {
		if b {
			n++
		}
	}
	if n != 1 || (*report && flag.NArg() != len(models)) || (!*report && flag.NArg() != 0) || collectData && (*runtime == "" || *model == "" || *out == "") {
		return errors.New("select -check, -questions, -report LOGS, or -runtime -model -out")
	}
	labels, e := collect(ctx, *adapter)
	if e != nil {
		return e
	}
	qs, h, e := deck(labels)
	if e != nil {
		return e
	}
	if *check {
		fmt.Printf("5 profiles, 10 menus, %d questions, SHA-256 %s\n", len(qs), h)
		return nil
	}
	if *cards {
		enc := json.NewEncoder(os.Stdout)
		for _, q := range qs {
			if e = enc.Encode(q); e != nil {
				return e
			}
		}
		return nil
	}
	if !*report {
		return capture(ctx, qs, h, *adapter, *runtime, *model, *out, *prior)
	}
	found := map[string]recording{}
	for _, path := range flag.Args() {
		b, e := read(path)
		if e != nil {
			return e
		}
		t, e := decode(b, qs, h, false)
		if e != nil {
			return e
		}
		found[t.head.Model] = t
	}
	if len(found) != len(models) {
		return errors.New("duplicate or absent model")
	}
	var buf strings.Builder
	if e = render(&buf, qs, h, found); e != nil {
		return e
	}
	_, e = io.WriteString(os.Stdout, buf.String())
	return e
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if e := run(ctx); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
