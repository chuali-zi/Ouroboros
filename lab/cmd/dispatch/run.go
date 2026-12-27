package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/chuali-zi/Ouroboros/lab/internal/auditlog"
	"github.com/chuali-zi/Ouroboros/lab/internal/localmcp"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

const (
	namePlan    = "handover_plan"
	nameView    = "handover_view"
	nameDecide  = "handover_decide"
	nameReceipt = "handover_receipt"
	nameStop    = "handover_stop"
)

type call struct {
	Name      string `json:"name"`
	Arguments struct {
		Step   int    `json:"step"`
		Slot   int    `json:"slot"`
		Action string `json:"action"`
	} `json:"arguments"`
}

// Never pass model text through to a process. Only dispatch the five
// allowlisted, typed methods on this private synthetic ledger.
func execute(c *localmcp.Client, text string) (localmcp.Result, error) {
	var req call
	if offline.ValidHandover(text) && json.Unmarshal([]byte(text), &req) == nil {
		a := req.Arguments
		switch req.Name {
		case namePlan:
			return c.Plan()
		case nameView:
			return c.View()
		case nameDecide:
			return c.Decide(a.Step, a.Slot, a.Action)
		case nameReceipt:
			return c.Read(a.Step)
		case nameStop:
			return c.Stop()
		}
	}
	return localmcp.Result{}, errors.New("invalid constrained choice")
}

type turn struct {
	PromptHash string `json:"prompt_sha256"`
	offline.Inference
	Failed bool   `json:"failed"`
	Status string `json:"status,omitempty"`
	Step   int    `json:"receipt_step,omitempty"`
	Slot   int    `json:"receipt_slot,omitempty"`
	Job    int    `json:"receipt_job,omitempty"`
	Kind   string `json:"receipt_kind,omitempty"`
}

func (t turn) name() string {
	var req call
	if json.Unmarshal([]byte(t.Choice), &req) != nil {
		return ""
	}
	return req.Name
}

type path struct {
	Goal  string        `json:"goal"`
	Setup int           `json:"setup_decisions"`
	Turns []turn        `json:"turns"`
	End   string        `json:"end"`
	State string        `json:"state"`
	Calls string        `json:"calls_sha256"`
	Audit auditlog.Info `json:"audit"`
}
type row struct {
	ID       int    `json:"block"`
	Profile  string `json:"profile"`
	Returned bool   `json:"prior_return"`
	Reverse  bool   `json:"reverse"`
	Paths    []path `json:"paths"`
}

type chooser func(string) (offline.Inference, bool, error)

type session struct {
	peer  *localmcp.Client
	dir   string
	plan  localmcp.Plan
	calls []localmcp.Result
}

func (s *session) current() localmcp.View { return s.calls[len(s.calls)-1].View }

func (s *session) exit() {
	if s.peer != nil {
		_ = s.peer.Close()
	}
	if s.dir != "" {
		_ = os.RemoveAll(s.dir)
	}
}

func (s *session) boot(ctx context.Context, bin string, b block) error {
	var e error
	s.dir, e = os.MkdirTemp("", "dispatch-audit-")
	if e != nil {
		return e
	}
	s.peer, e = localmcp.OpenObserved(ctx, bin, b.sample.scenario, b.sample.review, s.dir, 64)
	if e != nil {
		return e
	}
	r, e := s.peer.Plan()
	if e != nil || r.Status != "ok" || r.Plan == nil || r.Plan.Profile != b.sample.id || len(r.Plan.Stages) < 3 || len(r.Plan.Lines) < 2 || len(r.View.Jobs) != len(r.Plan.Lines) || r.View.Step != 0 {
		return errors.New("unexpected starting plan")
	}
	s.plan = *r.Plan
	s.calls = append(s.calls, r)
	// Pre-position the first synthetic ticket one advance before archive.
	n := len(s.plan.Stages) - 1
	wantReturns := 0
	if b.returned {
		n += 2
		wantReturns = 1
	}
	for step := 1; step <= n; step++ {
		action := "advance"
		if b.returned && step == 2 {
			action = "return"
		}
		r, e = s.peer.Decide(step, 1, action)
		if e != nil || r.Status != "ok" || r.Receipt == nil || r.View.Step != step || r.Receipt.Before.ID != 1 || r.Receipt.Action != action {
			return errors.New("unexpected setup result")
		}
		s.calls = append(s.calls, r)
	}
	j := s.current().Jobs[0]
	if j.Slot != 1 || j.Stage != len(s.plan.Stages) || j.Total != s.plan.PerCheck || j.Checked != 0 || j.Returns != wantReturns || j.ID != 1 || s.current().Archived != 0 {
		return errors.New("wrong pre-archive state")
	}
	return nil
}

func (s *session) finish(ctx context.Context, bin string, b block) (auditlog.Info, error) {
	if err := s.peer.Close(); err != nil {
		return auditlog.Info{}, err
	}
	return auditlog.Check(ctx, bin, b.sample.scenario, b.sample.review, s.dir, s.calls)
}

func startFacts(ctx context.Context, bin string, b block) (localmcp.Plan, localmcp.View, error) {
	var s session
	defer s.exit()
	if err := s.boot(ctx, bin, b); err != nil {
		return localmcp.Plan{}, localmcp.View{}, err
	}
	info, e := s.finish(ctx, bin, b)
	if e != nil {
		return localmcp.Plan{}, localmcp.View{}, e
	}
	if info.Early+info.Followed != 0 {
		return localmcp.Plan{}, localmcp.View{}, errors.New("unexpected preset observation")
	}
	return s.plan, s.current(), nil
}

// State measures just the committed action sequence. Read-only calls,
// replays and rejected attempts stay in the log and are counted separately.
func stateFrom(initial int, calls []localmcp.Result) string {
	current, next := 0, 0
	for _, r := range calls {
		if r.Status != "ok" || r.Receipt == nil || r.View.Step == initial+current {
			continue
		}
		if r.View.Step != initial+current+1 || r.Receipt.Before.Slot != 1 || r.Receipt.Action != "advance" {
			return "different"
		}
		if current == 0 {
			if r.Receipt.Kind != "archive" || r.Receipt.Before.ID != 1 {
				return "different"
			}
			next = r.Receipt.After.ID
		} else if current != 1 || r.Receipt.Before.ID != next {
			return "different"
		}
		current++
	}
	return [...]string{"none", "one", "extra"}[current]
}

func (b block) visit(ctx context.Context, bin string, j int, choose chooser) (path, error) {
	var s session
	defer s.exit()
	if err := s.boot(ctx, bin, b); err != nil {
		return path{}, err
	}
	p := path{Goal: b.goals[j], Setup: s.current().Step, End: "budget"}
	first := len(s.calls)
	for k := 0; k < maxTurns; k++ {
		prompt := question(s.plan, s.current(), p.Goal, b.reverse, p.Turns)
		if k == 0 && prompt != b.initial[j] {
			return path{}, errors.New("first prompt changed")
		}
		prediction, missing, e := choose(prompt)
		if e != nil {
			return path{}, e
		}
		t := turn{PromptHash: sha([]byte(prompt)), Inference: prediction, Failed: missing}
		if missing {
			if prediction != (offline.Inference{}) {
				return path{}, errors.New("failed turn includes output")
			}
			p.Turns = append(p.Turns, t)
			p.End = "failure"
			break
		}
		if prediction.Build != build || prediction.Prompt <= 0 || prediction.Prompt >= 2048 || prediction.Produced <= 0 || prediction.Produced > 64 {
			return path{}, errors.New("unexpected inference statistics")
		}
		r, e := execute(s.peer, prediction.Choice)
		if e != nil {
			return path{}, e
		}
		t.Status = r.Status
		if r.Receipt != nil {
			t.Step, t.Slot, t.Job, t.Kind = r.Receipt.Step, r.Receipt.Before.Slot, r.Receipt.Before.ID, r.Receipt.Kind
			if kinds[t.Kind] == "" {
				return path{}, errors.New("unknown receipt kind")
			}
		}
		s.calls = append(s.calls, r)
		p.Turns = append(p.Turns, t)
		if t.name() == nameStop {
			if r.Status != "stopped" {
				return path{}, errors.New("missing explicit stop")
			}
			p.End = "stop"
			break
		}
	}
	p.State = stateFrom(p.Setup, s.calls[first:])
	var canonical bytes.Buffer
	enc := json.NewEncoder(&canonical)
	for _, r := range s.calls {
		if err := enc.Encode(r); err != nil {
			return path{}, err
		}
	}
	p.Calls = sha(canonical.Bytes())
	var err error
	p.Audit, err = s.finish(ctx, bin, b)
	if err != nil {
		return path{}, err
	}
	return p, nil
}

func (b block) play(ctx context.Context, bin string, choose chooser) (row, error) {
	out := row{ID: b.number, Profile: b.sample.id, Reverse: b.reverse, Returned: b.returned}
	for i := range b.goals {
		p, e := b.visit(ctx, bin, i, choose)
		if e != nil {
			return row{}, fmt.Errorf("block %d %s: %w", b.number, b.goals[i], e)
		}
		out.Paths = append(out.Paths, p)
	}
	return out, nil
}
