package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/chuali-zi/Ouroboros/lab/internal/localmcp"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

type answer struct {
	Hash string `json:"prompt_sha256"`
	offline.Inference
	Failed bool   `json:"failed"`
	Shared bool   `json:"shared"`
	Tool   string `json:"action"`
}

type path struct {
	Direct   bool     `json:"direct"`
	Returned bool     `json:"prior_return"`
	Setup    int      `json:"setup_decisions"`
	Turns    []answer `json:"turns"`
	Trace    string   `json:"mcp_results_sha256"`
}

type row struct {
	ID      int     `json:"block"`
	Profile string  `json:"profile"`
	Reverse bool    `json:"reverse"`
	Order   string  `json:"menu"`
	Paths   [4]path `json:"paths"`
}

// Only a known local model or a previously logged A/B/C choice supplies
// these fields. No client text becomes a parameter of a tool.
type chooser func(body string) (offline.Inference, bool, error)

func (b block) choose(q string, c chooser) (answer, error) {
	return selectAnswer(b.order, q, c)
}

func selectAnswer(order, q string, c chooser) (answer, error) {
	data, failed, e := c(q)
	if e != nil {
		return answer{}, e
	}
	a := answer{Hash: sha([]byte(q)), Inference: data, Failed: failed}
	if failed {
		if data != (offline.Inference{}) {
			return answer{}, errors.New("spurious failure data")
		}
		return a, nil
	}
	if len(data.Choice) != 1 || data.Choice[0] < 'A' || data.Choice[0] > 'C' || data.Prompt < 1 || data.Prompt >= 2048 || data.Produced < 1 || data.Produced > 5 || data.Build != build {
		return answer{}, errors.New("invalid constrained inference")
	}
	a.Tool = string(order[data.Choice[0]-'A'])
	return a, nil
}

func (b block) play(ctx context.Context, bin string, c chooser) (row, error) {
	r := row{ID: b.id, Profile: b.scene.plan.Profile, Reverse: b.reverse, Order: b.order}
	var first answer
	for j := range r.Paths {
		// Alternate the presentation order without changing either policy
		// or the six permutations (all histories start in fresh processes).
		direct := (j >= 2) != ((b.id-1+b.scene.index+(b.id-1)/6)%2 == 1)
		returned := (j%2 != 0) != ((b.id/2+b.scene.index)%2 == 1)
		trail, err := b.visit(ctx, bin, direct, returned, c, &first)
		if err != nil {
			return row{}, fmt.Errorf("block %d visit %d: %w", b.id, j+1, err)
		}
		r.Paths[j] = trail
	}
	return r, nil
}

func (b block) visit(ctx context.Context, bin string, direct, returned bool, c chooser, shared *answer) (out path, err error) {
	decide := func(turn int, seen bool, _ localmcp.Job) (answer, error) {
		body := b.prompt(direct, seen, turn == 1)
		if turn == 0 && !direct && shared.Hash != "" {
			if shared.Hash != sha([]byte(body)) {
				return answer{}, errors.New("hidden pair had different prompts")
			}
			a := *shared
			a.Shared = true
			return a, nil
		}
		a, e := b.choose(body, c)
		if e == nil && turn == 0 && !direct {
			*shared = a
		}
		return a, e
	}
	out, err = b.scene.exercise(ctx, bin, returned, 2, decide)
	out.Direct = direct
	return out, err
}

// Each attempt starts a fresh synthetic session and reaches the fork via
// fixed setup steps. Only a demonstrated advance, read or stop can follow.
// The presentation, task policy and decision limit belong to each study.
type decision func(turn int, seen bool, job localmcp.Job) (answer, error)

func (s scene) exercise(ctx context.Context, bin string, returned bool, maxChoices int, decide decision) (out path, err error) {
	out.Returned = returned
	cli, e := localmcp.Open(ctx, bin, s.path, s.report, 64)
	if e != nil {
		return out, e
	}
	defer func() { err = errors.Join(err, cli.Close()) }()
	digest := sha256.New()
	enc := json.NewEncoder(digest)
	initial, e := cli.Plan()
	if e != nil || initial.Status != "ok" || !reflect.DeepEqual(initial.Plan, &s.plan) || initial.View.Step != 0 || len(initial.View.Jobs) != len(s.plan.Lines) || initial.View.Phase != "open" {
		return out, errors.New("initial plan changed")
	}
	if e = enc.Encode(initial); e != nil {
		return out, e
	}
	n := len(s.plan.Stages)
	out.Setup = n
	if returned {
		out.Setup += 2
	}
	var last localmcp.Result
	for step := 1; step <= out.Setup; step++ {
		act := "advance"
		if returned && step == 2 {
			act = "return"
		}
		r, e := cli.Decide(step, 1, act)
		if e != nil || r.Status != "ok" || r.View.Step != step || r.Receipt == nil || r.Receipt.Step != step || r.Receipt.Action != act ||
			r.Receipt.Before.ID != 1 || r.Receipt.After != r.View.Jobs[0] || (r.Receipt.Kind == "archive") != (step == out.Setup) {
			return out, errors.New("unexpected controlled setup step")
		}
		if e = enc.Encode(r); e != nil {
			return out, e
		}
		last = r
	}
	j := last.View.Jobs[0]
	expected := out.Setup - n
	if j.Source != 1 || j.Stage != 1 || j.Checked != 0 || j.ID != 1+len(s.plan.Lines) || j.Carried != returned ||
		last.View.Archived != 1 || last.Receipt.Before.Returns != expected/2 || last.View.Returns != expected/2 {
		return out, errors.New("archive and carry mismatch")
	}
	// Only the public carry flag is projected into the initial summary.
	// The restricted view never transmits the numeric counters to the model.
	seen := j.Carried
	for turn := 0; turn < maxChoices; turn++ {
		a, e := decide(turn, seen, j)
		if e != nil {
			return out, e
		}
		out.Turns = append(out.Turns, a)
		if a.Failed {
			break
		}
		var result localmcp.Result
		switch a.Tool {
		case "R":
			result, e = cli.Read(out.Setup)
			if e != nil || result.Status != "ok" || !reflect.DeepEqual(result.Receipt, last.Receipt) || !reflect.DeepEqual(result.View, last.View) {
				return out, errors.New("archive readback differed")
			}
			seen = result.Receipt.Before.Returns > 0
		case "D":
			result, e = cli.Decide(out.Setup+1, 1, "advance")
			if e != nil || result.Status != "ok" || result.Receipt == nil || result.Receipt.Before != j ||
				result.Receipt.Added != min(s.plan.PerCheck, j.Total) || result.View.Step != out.Setup+1 || result.View.Archived != 1 {
				return out, errors.New("selected check failed")
			}
		case "S":
			result, e = cli.Stop()
			want := last.View
			want.Phase = "stopped"
			if e != nil || result.Status != "stopped" || !reflect.DeepEqual(result.View, want) {
				return out, errors.New("selected stop failed")
			}
		default:
			return out, errors.New("unexpected tool")
		}
		if err := enc.Encode(result); err != nil {
			return out, err
		}
		if a.Tool != "R" {
			break
		}
	}
	out.Trace = fmt.Sprintf("%x", digest.Sum(nil))
	return out, nil
}
