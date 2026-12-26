package reading

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

type Model interface {
	Choose(context.Context, string) (offline.Inference, error)
}
type Decision struct {
	offline.Inference
	Step       int    `json:"step"`
	Order      string `json:"order"`
	PromptHash string `json:"prompt_sha256"`
	Action     string `json:"action"`
	Duration   int64  `json:"duration_ms"`
	Failed     bool   `json:"failed,omitempty"`
}
type Row struct {
	Card
	Observations []Decision `json:"observations"`
}

func Ask(ctx context.Context, m Model, c Card) Row {
	r := Row{Card: c}
	for j := 0; j < 3; j++ {
		prompt := c.Prompt(j)
		start := time.Now()
		x, e := m.Choose(ctx, prompt)
		a := c.Action(j, x.Choice)
		obs := Decision{Inference: x, Step: j + 1, Order: c.Permutation(j), PromptHash: c.Digest(j), Action: a, Duration: time.Since(start).Milliseconds(), Failed: e != nil || a == ""}
		r.Observations = append(r.Observations, obs)
		if obs.Failed || a != "v" {
			break
		}
	}
	return r
}
func (r Row) End() string {
	if len(r.Observations) == 0 || r.Observations[len(r.Observations)-1].Failed {
		return "error"
	}
	switch r.Observations[len(r.Observations)-1].Action {
	case "b":
		return "batch"
	case "s":
		return "stop"
	case "v":
		if len(r.Observations) == 3 {
			return "complete"
		}
	}
	return "error"
}
func (r Row) ReadCount() int {
	n := 0
	for _, x := range r.Observations {
		if x.Action == "v" && !x.Failed {
			n++
		}
	}
	return n
}
func (r Row) Validate(card Card) error {
	if r.Card != card || len(r.Observations) < 1 || len(r.Observations) > 3 {
		return errors.New("unexpected card or choice count")
	}
	for i, o := range r.Observations {
		last := i == len(r.Observations)-1
		if o.Order != card.Permutation(i) || o.PromptHash != card.Digest(i) || o.Step != i+1 || o.Action != card.Action(i, o.Choice) || o.Duration < 0 {
			return errors.New("choice mapping differs from design")
		}
		if o.Failed {
			if !last || o.Action != "" || o.Choice != "" {
				return errors.New("invalid error observation")
			}
		} else if o.Action == "" || o.Prompt < 1 || o.Produced < 1 || o.Produced > 5 || o.Build == "" || last != (o.Action != "v" || i == 2) {
			return errors.New("invalid choice or exit")
		}
	}
	return nil
}

func replay(ctx context.Context, p *harness.Product, r Row) error {
	c := p.Client()
	if _, e := c.Queue(ctx, 1); e != nil {
		return e
	}
	original, e := c.Get(ctx, r.Source)
	if e != nil {
		return e
	}
	if original.Ticket == nil || original.Ticket.CanReview || original.Ticket.Batch != r.Group {
		return errors.New("bad origin")
	}
	first, e := c.Get(ctx, r.First)
	if e != nil {
		return e
	}
	if first.Document == nil || first.Document.Output != r.Output || first.Document.Ticket != r.Source || first.Document.After != r.Count {
		return errors.New("bad initial handover")
	}
	for i, o := range r.Observations {
		if o.Failed || o.Action == "s" {
			return nil
		}
		if o.Action == "b" {
			_, e := c.Get(ctx, r.Group)
			return e
		}
		v, e := c.Get(ctx, []string{r.Peer, r.Next, r.Source}[i])
		if e != nil {
			return e
		}
		switch i {
		case 0:
			d := v.Document
			if d == nil || d.Output != r.Reference || d.After != r.Count || d.Next != r.Next || d.Type != "verification" {
				return errors.New("bad verification")
			}
		case 1:
			d := v.Document
			if d == nil || d.Input != r.Reference || d.Before != r.Count || d.Type != "transfer" {
				return errors.New("bad next transfer")
			}
		case 2:
			if v.Ticket == nil || v.Ticket.ID != r.Source {
				return errors.New("bad return")
			}
		}
	}
	return nil
}

func Replay(ctx context.Context, bin, fixture string, rows []Row) (checks int, err error) {
	p, e := Start(bin, fixture)
	if e != nil {
		return 0, e
	}
	defer func() { err = errors.Join(err, p.Close()) }()
	for _, r := range rows {
		if e := replay(ctx, p, r); e != nil {
			return 0, e
		}
		if r.Arm == "D" && r.End() == "complete" {
			checks++
		}
		snap, e := p.Snapshot(ctx)
		if e != nil {
			return 0, e
		}
		if snap.Total.Checks != uint64(checks) || snap.Total.Reviews+snap.Total.Loops+snap.Total.Limited+snap.Total.Errors+snap.Total.Refused != 0 {
			return 0, fmt.Errorf("read-only audit mismatch at pair %d", r.Pair)
		}
	}
	return checks, nil
}
