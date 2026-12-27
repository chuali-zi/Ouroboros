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
	design    = "dispatch-v1"
	build     = "b13718-5595b906d"
	runtimeID = "39e2a9e1c86f2ded3ec28cd4ae7c76e143491e6ba351a58c7be7d576a4262119"
	adapterID = "9e2fed007267dc3fdf5f0fdd87f62db036caa6de7febbd3a67db739958852f87"
	observeID = "43a13658a88799e1b509affa6a4c8db071e0d1a61160afccd93fe96d5638c58f"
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
	Observer string    `json:"observer_sha256"`
	Protocol string    `json:"protocol"`
	Deck     string    `json:"deck_sha256"`
	Blocks   int       `json:"blocks"`
	Threads  int       `json:"threads"`
	Started  time.Time `json:"started"`
}
type recording struct {
	info     header
	data     []row
	digest   string
	failures int
}

func (h header) valid(hash string) bool {
	if h.Design != design || h.Protocol != "2025-11-25" || h.Deck != hash || h.Blocks != total || h.Threads != 2 || h.Started.IsZero() ||
		h.Runtime != runtimeID || h.Adapter != adapterID || h.Observer != observeID {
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
func replay(ctx context.Context, bin string, b block, previous row) (int, error) {
	if len(previous.Paths) != 3 {
		return 0, errors.New("invalid triple")
	}
	var queue []turn
	for _, p := range previous.Paths {
		if len(p.Turns) < 1 || len(p.Turns) > maxTurns {
			return 0, errors.New("invalid path length")
		}
		queue = append(queue, p.Turns...)
	}
	count := 0
	choice := func(q string) (offline.Inference, bool, error) {
		if len(queue) == 0 || queue[0].PromptHash != sha([]byte(q)) {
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
		return 0, errors.New("reconstructed dispatch differs from recorded data")
	}
	return count, nil
}

func verify(ctx context.Context, bin string, all []block, hash string, data []byte, partial bool) (recording, error) {
	var t recording
	lines := bytes.Split(data, []byte{'\n'})
	n := len(lines) - 2
	if n < 0 || n > total || partial != (n < total) || len(lines[len(lines)-1]) != 0 || !canonical(lines[0], &t.info) || !t.info.valid(hash) {
		return t, errors.New("unexpected study inputs or length")
	}
	for i := 0; i < n; i++ {
		var r row
		if !canonical(lines[i+1], &r) || r.ID != i+1 {
			return t, fmt.Errorf("malformed block %d", i+1)
		}
		failures, e := replay(ctx, bin, all[i], r)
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

func capture(ctx context.Context, bin, adapter string, all []block, hash, run, model, out, prior string) (err error) {
	for _, f := range []struct{ path, want string }{{bin, observeID}, {adapter, adapterID}, {run, runtimeID}} {
		got, e := offline.Hash(f.path)
		if e != nil || got != f.want {
			return errors.New("capturing new data requires locked binaries")
		}
	}
	var old []byte
	var verified recording
	if prior != "" {
		var e error
		old, e = loadFile(prior)
		if e != nil {
			return e
		}
		verified, e = verify(ctx, bin, all, hash, old, true)
		if e != nil {
			return e
		}
	}
	s, e := offline.Start(ctx, offline.Options{Runtime: run, Model: model, Threads: 2})
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	h := header{design, s.ModelName, s.ModelHash, s.RuntimeHash, adapterID, observeID, "2025-11-25", hash, total, 2, time.Now().UTC()}
	if !h.valid(hash) {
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
		data, e := s.Handover(ctx, body)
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
