package main

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
)

const steps = 8192

var modes = []string{"轮流前进", "抽组前进", "抽组可退"}

type trajectory struct {
	trace                                                 []extended
	changed, distinct, rich, firstRepeat, firstSeen, late int
	archives, returns, carried, added, erased             int
	bytes, maxBytes                                       int
}

// Keys are fixed by slot order. The primary projection excludes every
// identifier, all cumulative counts and even both return flags.
type state [4][3]uint8
type extended struct {
	state
	flags [4][2]bool
}

func (x *extended) set(j job) {
	x.state[j.Slot-1] = [3]uint8{uint8(j.Stage), uint8(j.Total), uint8(j.Checked)}
	x.flags[j.Slot-1] = [2]bool{j.Carried, j.Returns > 0}
}

func longScript(p scenario, mode int) *script {
	s := begin(p, steps)
	rng := rand.New(rand.NewSource(20261227))
	for n := 0; n < steps; n++ {
		slot, back := 1+n%len(p.Lines), false
		if mode != 0 {
			// Consume both draws on every step, including the first stage.
			slot = 1 + rng.Intn(len(p.Lines))
			coin := rng.Intn(5)
			back = mode == 2 && coin == 0 && s.job(slot).Stage > 1
		}
		s.decide(slot, back)
	}
	s.expect(fmt.Sprintf("%d 1 advance", steps+1), "exhausted", 0)
	s.expect(fmt.Sprintf("read %d", steps), "ok", steps)
	return s
}

func measure(s *script) (trajectory, error) {
	z := trajectory{firstRepeat: -1, firstSeen: -1}
	if len(s.history) != steps || len(s.size) != steps+3 || s.phase != "exhausted" {
		return z, errors.New("incomplete trajectory")
	}
	initial := begin(s.profile, steps)
	var cur extended
	for i := range initial.lines {
		cur.set(initial.job(i + 1))
	}
	z.trace = make([]extended, 1, steps+1)
	z.trace[0] = cur
	seen := map[state]int{cur.state: 0}
	rich := map[extended]bool{cur: true}
	completed := 0
	// Every recorded reply has already matched the independent model.
	// Only measure the response lines for the committed decisions.
	for _, r := range s.history {
		before := cur.state
		cur.set(r.After)
		z.trace = append(z.trace, cur)
		if before != cur.state {
			z.changed++
		}
		if prior, ok := seen[cur.state]; !ok {
			seen[cur.state] = r.Step
			if r.Step > steps*3/4 {
				z.late++
			}
		} else if z.firstRepeat < 0 {
			z.firstRepeat, z.firstSeen = r.Step, prior
		}
		rich[cur] = true
		z.added += r.Added
		switch r.Kind {
		case "archive":
			z.archives++
			completed += r.Before.Total * len(s.profile.Stages)
			if r.After.Carried {
				z.carried++
			}
		case "return":
			z.returns++
			z.erased += r.Before.Total + r.Before.Checked
		}
		z.bytes += s.size[r.Step] // first reply is the plan
		z.maxBytes = max(z.maxBytes, s.size[r.Step])
	}
	z.distinct, z.rich = len(seen), len(rich)
	for _, j := range s.snapshot().Jobs {
		completed += (j.Stage-1)*j.Total + j.Checked
	}
	if z.added-z.erased != completed || z.changed != steps || z.distinct > z.rich {
		return z, errors.New("invalid total work or projection")
	}
	return z, nil
}

func sequences(ctx context.Context, binary string, p scenario) ([]trajectory, error) {
	var series []trajectory
	slots := make([]int, steps)
	for mode := range modes {
		s := longScript(p, mode)
		if e := s.run(ctx, binary); e != nil {
			return nil, fmt.Errorf("%s: %w", modes[mode], e)
		}
		for i, r := range s.history {
			if mode == 1 {
				slots[i] = r.Before.Slot
			}
			if mode == 2 && slots[i] != r.Before.Slot {
				return nil, errors.New("paired slot schedules differ")
			}
		}
		x, e := measure(s)
		if e != nil {
			return nil, e
		}
		if mode == 0 && !periodic(p, x.trace) {
			return nil, errors.New("round-robin period mismatch")
		}
		series = append(series, x)
	}
	return series, nil
}

// An upper period, not necessarily the smallest. After the special first
// job each line sees one of every total 1..M-1 over a complete cycle.
func period(p scenario) int {
	n := 0
	for t := 1; t < p.Max; t++ {
		n += (t + p.Per - 1) / p.Per
	}
	return n * len(p.Stages) * len(p.Lines)
}

func periodic(p scenario, trace []extended) bool {
	first := (len(p.Stages)-1)*len(p.Lines) + 1
	stride := period(p)
	if len(trace) <= first+stride {
		return false
	}
	for i := first + stride; i < len(trace); i++ {
		if trace[i] != trace[i-stride] {
			return false
		}
	}
	return true
}
