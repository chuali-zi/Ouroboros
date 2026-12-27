package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

const (
	design     = "handover-v1"
	build      = "b13718-5595b906d"
	runtimeID  = "39e2a9e1c86f2ded3ec28cd4ae7c76e143491e6ba351a58c7be7d576a4262119"
	adapterID  = "9e2fed007267dc3fdf5f0fdd87f62db036caa6de7febbd3a67db739958852f87"
	rotationID = "169e56c58e467afd5a1ee70df4798925fc3a63d4d09de75870ca0c4cfb315e10"
)

var models = []struct{ name, hash string }{
	{"Qwen3-0.6B-Q8_0.gguf", "9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031"},
	{"Qwen3-1.7B-Q8_0.gguf", "061b54daade076b5d3362dac252678d17da8c68f07560be70818cace6590cb1a"},
	{"qwen2.5-1.5b-instruct-q4_k_m.gguf", "6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e"},
}

type header struct {
	Design   string    `json:"design"`
	Model    string    `json:"model"`
	Weights  string    `json:"weights_sha256"`
	Runtime  string    `json:"runtime_sha256"`
	Adapter  string    `json:"adapter_sha256"`
	Rotation string    `json:"rotation_sha256"`
	Protocol string    `json:"protocol"`
	Deck     string    `json:"deck_sha256"`
	Blocks   int       `json:"blocks"`
	Threads  int       `json:"threads"`
	Started  time.Time `json:"started"`
}

// Keep the two studies' rows and choices distinct while sharing a strict
// transport. Recorded actions, answer order and tool results are verified
// by replay. Only the original constrained letters are supplied as input.
type observation interface {
	number() int
	choices() []answer
}

type sessionBlock[R observation] interface {
	play(context.Context, string, chooser) (R, error)
}

type study[R observation, B sessionBlock[R]] struct {
	name  string
	count int
	all   []B
}

type journal[R observation] struct {
	info     header
	data     []R
	digest   string
	failures int
}

type recording = journal[row]

func receipts(all []block) study[row, block] { return study[row, block]{design, total, all} }
func (h header) valid(hash string) bool      { return h.matches(hash, design, total) }

func (h header) matches(hash, design string, total int) bool {
	if h.Design != design || h.Protocol != "2025-11-25" || h.Deck != hash || h.Blocks != total || h.Threads != 2 || h.Started.IsZero() ||
		h.Runtime != runtimeID || h.Adapter != adapterID || h.Rotation != rotationID {
		return false
	}
	for _, m := range models {
		if h.Model == m.name && h.Weights == m.hash {
			return true
		}
	}
	return false
}

func canonical(raw []byte, dst any) bool {
	if json.Unmarshal(raw, dst) != nil {
		return false
	}
	b, e := json.Marshal(dst)
	return e == nil && bytes.Equal(b, raw)
}

func loadFile(path string) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	const maximum = 2 << 20
	data, e := io.ReadAll(io.LimitReader(f, maximum+1))
	if e != nil || len(data) > maximum {
		return nil, errors.New("journal size")
	}
	return data, nil
}

// Reuse only the raw constrained choices during replay. Recreate the prompts,
// path ordering, decisions, stop points and tool-result digests from scratch.
func (r row) number() int { return r.ID }
func (previous row) choices() []answer {
	var queue []answer
	for _, p := range previous.Paths {
		if len(p.Turns) < 1 || len(p.Turns) > 2 {
			return nil
		}
		for _, a := range p.Turns {
			if !a.Shared {
				queue = append(queue, a)
			}
		}
	}
	return queue
}

func replay[R observation](ctx context.Context, bin string, b sessionBlock[R], previous R) (int, error) {
	queue := previous.choices()
	if len(queue) == 0 {
		return 0, errors.New("invalid path length")
	}
	count := 0
	choice := func(q string) (offline.Inference, bool, error) {
		if len(queue) == 0 || queue[0].Hash != sha([]byte(q)) {
			return offline.Inference{}, false, errors.New("unexpected prompt during replay")
		}
		a := queue[0]
		queue = queue[1:]
		if a.Failed {
			count++
		}
		return a.Inference, a.Failed, nil
	}
	actual, e := b.play(ctx, bin, choice)
	if e != nil {
		return 0, e
	}
	if len(queue) != 0 || !reflect.DeepEqual(previous, actual) {
		return 0, errors.New("reconstructed handover differs from recorded data")
	}
	return count, nil
}

func verify(ctx context.Context, bin string, all []block, hash string, data []byte, partial bool) (recording, error) {
	return receipts(all).verify(ctx, bin, hash, data, partial)
}

func (s study[R, B]) verify(ctx context.Context, bin, hash string, data []byte, partial bool) (journal[R], error) {
	var t journal[R]
	total, all := s.count, s.all
	lines := bytes.Split(data, []byte{'\n'})
	n := len(lines) - 2
	if len(all) != total || n < 0 || n > total || partial != (n < total) || len(lines[len(lines)-1]) != 0 || !canonical(lines[0], &t.info) || !t.info.matches(hash, s.name, total) {
		return t, errors.New("unexpected study inputs or length")
	}
	for i := 0; i < n; i++ {
		var r R
		if !canonical(lines[i+1], &r) || r.number() != i+1 {
			return t, fmt.Errorf("malformed block %d", i+1)
		}
		failures, e := replay[R](ctx, bin, all[i], r)
		if e != nil {
			return t, e
		}
		t.failures += failures
		if t.failures >= 3 {
			return t, errors.New("failure cutoff reached")
		}
		t.data = append(t.data, r)
	}
	t.digest = sha(data)
	return t, nil
}

func (trial study[R, B]) capture(ctx context.Context, bin, adapter, hash, run, model, out, prior string) (err error) {
	design, total, all := trial.name, trial.count, trial.all
	if len(all) != total {
		return errors.New("unexpected block count")
	}
	for _, f := range []struct{ path, want string }{{bin, rotationID}, {adapter, adapterID}, {run, runtimeID}} {
		got, e := offline.Hash(f.path)
		if e != nil || got != f.want {
			return errors.New("capturing new data requires locked binaries")
		}
	}
	var old []byte
	var verified journal[R]
	if prior != "" {
		var e error
		old, e = loadFile(prior)
		if e != nil {
			return e
		}
		verified, e = trial.verify(ctx, bin, hash, old, true)
		if e != nil {
			return e
		}
	}
	s, e := offline.Start(ctx, offline.Options{Runtime: run, Model: model, Threads: 2})
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	h := header{design, s.ModelName, s.ModelHash, s.RuntimeHash, adapterID, rotationID, "2025-11-25", hash, total, 2, time.Now().UTC()}
	if !h.matches(hash, design, total) {
		return errors.New("unexpected local model or runtime")
	}
	if prior != "" {
		h.Started = verified.info.Started
		if verified.info != h {
			return errors.New("different resume inputs")
		}
	}
	f, e := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	w := json.NewEncoder(f)
	if prior == "" {
		e = w.Encode(h)
	} else {
		_, e = f.Write(old)
	}
	if e != nil {
		return e
	}
	failures := verified.failures
	choose := func(body string) (offline.Inference, bool, error) {
		data, e := s.Choose(ctx, body)
		if ctx.Err() != nil {
			return offline.Inference{}, false, ctx.Err()
		}
		if e != nil {
			failures++
			if failures >= 3 {
				return offline.Inference{}, false, errors.New("failure cutoff reached")
			}
			return offline.Inference{}, true, nil
		}
		return data, false, nil
	}
	for i := len(verified.data); i < len(all); i++ {
		x, e := all[i].play(ctx, bin, choose)
		if e != nil {
			return e
		}
		if e = w.Encode(x); e != nil {
			return e
		}
		if (i+1)%6 == 0 {
			if e = f.Sync(); e != nil {
				return e
			}
			fmt.Printf("%s %d/%d blocks done, %d failures\n", s.ModelName, i+1, total, failures)
		}
	}
	return f.Sync()
}
