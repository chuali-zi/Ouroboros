package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"reflect"
	"strconv"
	"strings"

	"github.com/chuali-zi/Ouroboros/lab/internal/localmcp"
)

var protocols = [...]string{"2025-06-18", "2025-11-25"}

type operation struct {
	verb       string
	step, slot int
	want       string
}

func (op operation) call(c *localmcp.Client) (localmcp.Result, error) {
	switch op.verb {
	case "plan":
		return c.Plan()
	case "view":
		return c.View()
	case "read":
		return c.Read(op.step)
	case "stop":
		return c.Stop()
	default:
		return c.Decide(op.step, op.slot, op.verb)
	}
}

func (op operation) line() string {
	switch op.verb {
	case "plan", "view", "stop":
		return op.verb
	case "read":
		return fmt.Sprintf("read %d", op.step)
	default:
		return fmt.Sprintf("%d %d %s", op.step, op.slot, op.verb)
	}
}

// The first job on line 1 needs one decision per stage. With one return,
// two extra decisions are needed. Use line 2 to age the original receipt.
func script(stages int, back bool) []operation {
	ops := []operation{{"plan", 0, 0, "ok"}, {"view", 0, 0, "ok"}}
	if !back {
		for i := 1; i <= stages; i++ {
			ops = append(ops, operation{"advance", i, 1, "ok"})
		}
		return append(ops, []operation{
			{"advance", stages + 1, 1, "exhausted"}, {"advance", 1, 1, "replayed"}, {"read", 1, 0, "ok"},
			{"stop", 0, 0, "exhausted"}, {"view", 0, 0, "ok"},
		}...)
	}
	const highest = 1<<31 - 1
	ops = append(ops, []operation{
		{"read", 0, 0, "invalid"}, {"read", highest, 0, "missing"},
		{"advance", highest, 1, "gap"}, {"advance", 1, highest, "invalid"}, {"advance", 0, 1, "invalid"},
		{"return", 1, 1, "start"}, {"advance", 1, 1, "ok"}, {"advance", 1, 1, "replayed"},
		{"advance", 1, 2, "conflict"}, {"return", 1, 1, "conflict"}, {"return", 2, 1, "ok"},
	}...)
	for i := 3; i <= 9; i++ {
		slot := 1
		if i > stages+2 {
			slot = 2
		}
		ops = append(ops, operation{"advance", i, slot, "ok"})
	}
	return append(ops, []operation{
		{"read", 1, 0, "expired"}, {"advance", 1, 1, "expired"}, {"read", 2, 0, "ok"},
		{"stop", 0, 0, "stopped"}, {"advance", 10, 1, "stopped"}, {"return", 2, 1, "replayed"},
		{"read", 2, 0, "ok"}, {"view", 0, 0, "ok"},
	}...)
}

type record struct {
	op     operation
	result localmcp.Result
}
type transcript []record
type visitors struct{ direct, back transcript }

func (r record) refused() bool {
	// Stopping an exhausted ledger succeeds. A new decision on it fails.
	return r.op.verb != "stop" && r.result.Status != "ok" && r.result.Status != "replayed"
}

// Preserve key presence (including zero and false) but ignore key order.
func equivalent(line []byte, result localmcp.Result) bool {
	data, err := json.Marshal(result)
	var a, b any
	return err == nil && json.Unmarshal(data, &a) == nil && json.Unmarshal(line, &b) == nil && reflect.DeepEqual(a, b)
}

func (l transcript) ordinary(ctx context.Context, binary, scene string, limit int) error {
	var input strings.Builder
	for _, item := range l {
		fmt.Fprintln(&input, item.op.line())
	}
	cmd := exec.CommandContext(ctx, binary, "-scenario", scene, "-limit", strconv.Itoa(limit))
	cmd.Stdin = strings.NewReader(input.String())
	var diagnostic bytes.Buffer
	cmd.Stderr = &diagnostic
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("ordinary CLI: %w", err)
	}
	lines := bytes.Split(out, []byte{'\n'})
	if diagnostic.Len() != 0 || len(lines) != len(l)+1 || len(lines[len(l)]) != 0 {
		return errors.New("unexpected ordinary CLI stream")
	}
	for i, r := range l {
		if !equivalent(lines[i], r.result) {
			return fmt.Errorf("ordinary CLI differs at call %d (%s)", i+1, r.op.line())
		}
	}
	return nil
}

func (l transcript) verify(plan localmcp.Plan, back bool) error {
	var previous localmcp.View
	var accepted []localmcp.Receipt
	for i, item := range l {
		op, r := item.op, item.result
		v := r.View
		if r.Status != op.want || len(v.Jobs) != len(plan.Lines) {
			return fmt.Errorf("unexpected response at call %d (%s)", i+1, op.line())
		}
		switch {
		case i == 0:
			if !reflect.DeepEqual(r.Plan, &plan) || v.Phase != "open" || v.Step != 0 || v.Returns != 0 || v.Archived != 0 {
				return errors.New("scenario plan or starting state differs")
			}
		case r.Receipt != nil && r.Status == "ok" && op.verb != "read":
			p := *r.Receipt
			if op.slot < 1 || op.slot > len(v.Jobs) || p.Step != len(accepted)+1 || p.Step != op.step || p.Action != op.verb ||
				p.Before != previous.Jobs[op.slot-1] || p.After != v.Jobs[op.slot-1] {
				return errors.New("decision receipt differs from observed transition")
			}
			for j, job := range previous.Jobs {
				if j != op.slot-1 && job != v.Jobs[j] {
					return errors.New("another equipment line changed")
				}
			}
			accepted = append(accepted, p)
		default:
			if op.verb == "stop" && previous.Phase == "open" {
				previous.Phase = "stopped"
			}
			if !reflect.DeepEqual(v, previous) {
				return errors.New("unexpected ledger change without a decision")
			}
			if p := r.Receipt; p != nil && (op.step < 1 || op.step > len(accepted) || *p != accepted[op.step-1]) {
				return errors.New("historical receipt differs from original")
			}
		}
		if v.Step != len(accepted) {
			return errors.New("unexpected decision count")
		}
		previous = v
	}
	n, phase := len(plan.Stages), "exhausted"
	if back {
		n, phase = 9, "stopped"
	}
	if previous.Phase != phase || previous.Step != n {
		return errors.New("unexpected terminal state")
	}
	return nil
}

func play(ctx context.Context, binary string, s scenario, version string) (pair visitors, err error) {
	n := len(s.plan.Stages)
	// Keep both processes live. While the first one advances and stops, the
	// second must remain at its starting point and use its own smaller limit.
	a, err := localmcp.OpenVersion(ctx, binary, s.profile, s.review, 64, version)
	if err != nil {
		return pair, err
	}
	defer func() { err = errors.Join(err, a.Close()) }()
	b, err := localmcp.OpenVersion(ctx, binary, s.profile, s.review, n, version)
	if err != nil {
		return pair, err
	}
	defer func() { err = errors.Join(err, b.Close()) }()
	for _, run := range []struct {
		client *localmcp.Client
		back   bool
		limit  int
		output *transcript
	}{
		{a, true, 64, &pair.back}, {b, false, n, &pair.direct},
	} {
		var calls transcript
		for _, op := range script(n, run.back) {
			result, e := op.call(run.client)
			if e != nil {
				return pair, fmt.Errorf("%s: %w", op.line(), e)
			}
			calls = append(calls, record{op, result})
		}
		if err := calls.verify(s.plan, run.back); err != nil {
			return pair, err
		}
		if err := calls.ordinary(ctx, binary, s.profile, run.limit); err != nil {
			return pair, err
		}
		*run.output = calls
	}
	direct, back := pair.direct.last(), pair.back.last()
	if direct.ID != len(s.plan.Lines)+1 || back.ID != direct.ID || direct.Source != 1 || back.Source != 1 ||
		direct.Carried || !back.Carried || back.Total != direct.Total+1 {
		return pair, errors.New("unexpected successor after return")
	}
	return pair, nil
}

func (l transcript) last() localmcp.Job { return l[len(l)-1].result.View.Jobs[0] }
