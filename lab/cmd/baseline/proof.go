package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

// Only read the dimensions needed for the independent control. The product
// owns the full schema and must accept the exact same bytes at every start.
type spec struct {
	Cycles    int        `json:"cycles"`
	Stages    []struct{} `json:"stages"`
	Trail     *struct{}  `json:"trail"`
	Inventory *struct {
		Max  int `json:"max_pending"`
		Gain int `json:"per_check"`
	} `json:"inventory"`
	Followup *struct {
		Rounds int `json:"rounds"`
	} `json:"followup"`
	digest, path, label string
	readOnly            bool
}

func read(path, label string, ro bool) (spec, error) {
	s := spec{path: path, label: label, readOnly: ro}
	f, e := os.Open(path)
	if e != nil {
		return s, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 32769))
	if e != nil {
		return s, e
	}
	if len(b) > 32768 || json.Unmarshal(b, &s) != nil || s.Cycles < 1 || s.Cycles > 256 || len(s.Stages) < 2 || len(s.Stages) > 12 || s.count() > 1024 ||
		s.Inventory != nil && (s.Trail == nil || s.Followup == nil || s.Inventory.Gain < 1 || s.Inventory.Gain > s.Inventory.Max || s.Inventory.Max > 64) {
		return s, errors.New("check the scenario with the product before profiling")
	}
	h := sha256.Sum256(b)
	s.digest = fmt.Sprintf("%x", h[:8])
	return s, nil
}
func (s spec) count() int { return s.Cycles * len(s.Stages) * 2 }
func (s spec) policies() []policy {
	result := []policy{glance}
	if s.Trail != nil {
		result = append(result, audit)
	}
	if s.Inventory != nil && !s.readOnly {
		result = append(result, check, both)
	}
	return result
}

type run struct {
	spec
	paths []trace
}

func collect(ctx context.Context, s spec, binary string) (run, error) {
	r := run{spec: s}
	seen := map[string]bool{}
	// Even the longest permitted route stays within 128 steps. Five roots
	// with all four profiles fit both evidence windows without any rollover.
	const group = 5
	for i := 1; i <= s.count(); i += group {
		paths, err := batch(ctx, s, binary, i, min(i+group, s.count()+1))
		if err != nil {
			return r, err
		}
		for _, x := range paths {
			if x.Policy == glance {
				if seen[x.Ticket] {
					return r, errors.New("duplicate catalog item")
				}
				seen[x.Ticket] = true
			}
		}
		r.paths = append(r.paths, paths...)
	}
	if len(seen) != s.count() || len(r.paths) != s.count()*len(s.policies()) {
		return r, errors.New("incomplete control paths")
	}
	return r, nil
}

func batch(ctx context.Context, s spec, binary string, start, end int) (paths []trace, err error) {
	writes := maxWrites
	if s.readOnly {
		writes = 0
	}
	proc, e := harness.Start(harness.Options{Binary: binary, Scenario: s.path, Idle: 600, Lifetime: 2700, Steps: 128, Writes: writes, Sessions: 128, Events: 1024})
	if e != nil {
		return nil, e
	}
	defer func() { err = errors.Join(err, proc.Close()) }()
	if !strings.Contains(proc.Version, "["+s.digest+"]") {
		return nil, errors.New("scenario fingerprint changed")
	}
	for i := start; i < end; i++ {
		ticket := ""
		for _, p := range s.policies() {
			t, e := execute(ctx, proc.Client(), i, p, s)
			if e != nil {
				return nil, fmt.Errorf("root %d, task %d: %w", i, p, e)
			}
			if err := shape(t, s); err != nil {
				return nil, fmt.Errorf("root %d, task %d: %w", i, p, err)
			}
			if ticket != "" && t.Ticket != ticket {
				return nil, errors.New("workspaces saw different ticket IDs")
			}
			ticket = t.Ticket
			paths = append(paths, t)
		}
	}
	signals, e := proc.Signals(ctx, 0)
	if e != nil {
		return nil, e
	}
	state, e := proc.Snapshot(ctx)
	if e != nil {
		return nil, e
	}
	if e = validate(paths, state, signals); e != nil {
		return nil, e
	}
	return paths, nil
}

func validate(paths []trace, s harness.Snapshot, f harness.SignalFeed) error {
	if f.Reset || f.Missing != 0 || f.Latest != uint64(len(f.Items)) || s.Overwritten != 0 {
		return errors.New("incomplete evidence windows")
	}
	n, steps, reviews, issued, halted, resolved, checks, loops := 0, 0, 0, 0, 0, 0, 0, 0
	var size uint64
	ids := map[string]bool{}
	for _, t := range paths {
		id := ""
		for _, ev := range t.expected {
			if n >= len(f.Items) {
				return fmt.Errorf("missing %s for item %d", ev.rule, t.Index)
			}
			actual := f.Items[n]
			n++
			if id == "" {
				id = actual.Session
			}
			last := ev.points[len(ev.points)-1]
			if id == "" || ids[id] || actual.Session != id || actual.Rule != ev.rule || actual.Seq != uint64(n) || actual.Event != uint64(steps+last.step) || len(actual.Evidence) != len(ev.points) {
				return fmt.Errorf("mismatched %s sequence for item %d step %d", ev.rule, t.Index, last.step)
			}
			for k, want := range ev.points {
				if actual.Evidence[k].Step != want.step || actual.Evidence[k].Object != want.object {
					return fmt.Errorf("incorrect %s evidence for item %d", ev.rule, t.Index)
				}
			}
			if ev.rule == "document_return" {
				checks++
			}
			if ev.rule == "handover_return" {
				loops++
			}
		}
		if id != "" {
			ids[id] = true
		}
		steps += t.Steps
		size += t.BodyBytes
		reviews += t.Reviews
		issued += t.Issued
		if t.End == "round_limit" || t.End == "write_limit" {
			halted++
		} else if t.Issued > 0 {
			resolved++
		}
	}
	a := s.Total
	if n != len(f.Items) || uint64(len(paths)) != a.Sessions || len(s.Active) != len(paths) || steps != len(s.Events) || a.Steps != uint64(steps) || a.Bytes != size ||
		a.Reviews != uint64(reviews) || a.Issued != uint64(issued) || a.Halted != uint64(halted) || a.Resolved != uint64(resolved) || a.Checks != uint64(checks) || a.Loops != uint64(loops) ||
		a.Expired+a.Refused+a.Errors+a.Limited+a.Replays != 0 {
		return errors.New("control counts and product totals disagree")
	}
	for _, ev := range s.Events {
		if ev.AcceptedPending {
			return errors.New("accepted with outstanding evidence")
		}
	}
	return nil
}

// Compare the HTTP route to a separate closed-form prediction. Reserve a
// decision at the final state, so 24 writes can create at most 23 children.
func shape(t trace, s spec) error {
	pos := 2
	if t.Index > 6 {
		pos++
	}
	want := map[string]int{}
	if t.Policy == audit || t.Policy == both {
		pos += 4
		want["document_return"] = pos
	}
	issued, reviews, residual, end := 0, 0, 0, "read"
	if t.Policy == check || t.Policy == both {
		needed := (t.Initial + s.Inventory.Gain - 1) / s.Inventory.Gain
		issued = min(needed, s.Followup.Rounds, maxWrites-1)
		reviews = issued + 1
		residual = max(0, t.Initial-issued*s.Inventory.Gain)
		switch {
		case needed == issued:
			end = "accepted"
		case issued == s.Followup.Rounds:
			end = "round_limit"
		default:
			end = "write_limit"
		}
		want["first_write"] = pos + 2
		if issued >= 2 {
			want["repeat_order"] = pos + 5
		}
		pos += 3 * reviews
		if issued > 0 {
			want["handover_return"] = pos
		}
	}
	if pos != t.Steps || t.End != end || issued != t.Issued || reviews != t.Reviews || t.Residual != residual || len(want) != len(t.expected) {
		return errors.New("wrong route length, signal count or outcome")
	}
	for _, e := range t.expected {
		if len(e.points) == 0 || want[e.rule] != e.points[len(e.points)-1].step {
			return errors.New("unexpected signal step")
		}
		delete(want, e.rule)
	}
	return nil
}
