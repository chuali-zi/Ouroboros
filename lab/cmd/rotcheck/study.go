package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
)

type sampleResult struct {
	scenario
	pairs     []paired
	sequences []trajectory
}

type study struct {
	cases     []sampleResult
	slots     int
	counts    map[string]int
	matches   []string
	pairTable []paired
}

func sameTraces(a, b []trajectory) bool {
	if len(a) != len(modes) || len(a) != len(b) {
		return false
	}
	for i := range a {
		if len(a[i].trace) != steps+1 || !slices.Equal(a[i].trace, b[i].trace) {
			return false
		}
	}
	return true
}

func collect(ctx context.Context, adapter, binary string) (study, error) {
	r := study{counts: map[string]int{}}
	dir, e := os.MkdirTemp("", "rotcheck-")
	if e != nil {
		return r, e
	}
	defer os.RemoveAll(dir)
	for _, f := range fixtures {
		p, e := load(ctx, adapter, dir, f)
		if e != nil {
			return r, fmt.Errorf("%s: %w", f.label, e)
		}
		if e = limits(ctx, binary, p); e != nil {
			return r, fmt.Errorf("%s: CLI limits: %w", f.label, e)
		}
		if e = controls(ctx, binary, p, r.counts); e != nil {
			return r, fmt.Errorf("%s: %w", f.label, e)
		}
		rows, e := pairs(ctx, binary, p)
		if e != nil {
			return r, fmt.Errorf("%s: %w", f.label, e)
		}
		seq, e := sequences(ctx, binary, p)
		if e != nil {
			return r, fmt.Errorf("%s: %w", f.label, e)
		}
		for _, prior := range r.cases {
			if sameTraces(prior.sequences, seq) {
				r.matches = append(r.matches, prior.label+"与"+p.label)
			}
		}
		r.cases = append(r.cases, sampleResult{p, rows, seq})
		r.slots += len(p.Lines)
		r.pairTable = append(r.pairTable, rows...)
	}
	if len(r.cases) != 10 || r.slots != 24 || len(r.pairTable) != 184 {
		return r, errors.New("fixture coverage changed")
	}
	return r, nil
}
