package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"
)

type flags uint8

const (
	paths flags = 1 << iota
	shifts
	load
	order
	evidence
	insufficient
)

var names = []string{"paths", "shifts", "load", "order", "evidence", "insufficient"}

func (f flags) tags(labels []string) string {
	var out []string
	for i, l := range labels {
		if f&(1<<i) != 0 {
			out = append(out, l)
		}
	}
	return strings.Join(out, "+")
}

// Check the exact aggregate-only contract. Do not allow a forgotten,
// omitted, null-valued, or additional per-ticket field to pass silently.
func summary(raw json.RawMessage) (string, flags, error) {
	var values map[string]json.RawMessage
	if json.Unmarshal(raw, &values) != nil || len(values) != 1+len(names) {
		return "", 0, errors.New("sensitivity schema")
	}
	var state string
	if json.Unmarshal(values["state"], &state) != nil || !slices.Contains([]string{"stable", "changed", "limited", "deferred"}, state) {
		return "", 0, errors.New("invalid state")
	}
	var bits flags
	for i, name := range names {
		switch string(values[name]) {
		case "true":
			bits |= 1 << i
		case "false":
		default:
			return "", 0, errors.New("missing or non-boolean flag")
		}
	}
	return state, bits, nil
}

func (f flow) fallback() bool {
	return f.Assets == "行业通用对象" || f.Process == "行业基础流程"
}
func (f flow) identity() string {
	return f.Industry + "/" + strings.Join(f.Equipment, "+") + "/" + strings.Join(f.Stages, ">")
}

// Use only observable business facts from the two CLI reports. A reference
// flow must have exactly one partner before its order, shift and load count.
func differences(full, less result) flags {
	if less.code == 1 {
		return insufficient
	}
	index := map[string][]flow{}
	var b flags
	for _, f := range less.After {
		if f.fallback() {
			b |= paths | evidence | insufficient
			continue
		}
		if len(f.Notes) > 0 {
			b |= evidence
		}
		key := f.identity()
		index[key] = append(index[key], f)
	}
	for _, f := range full.After {
		next := index[f.identity()]
		if len(next) != 1 {
			b |= paths
			continue
		}
		delete(index, f.identity())
		g := next[0]
		if f.Index != g.Index {
			b |= order
		}
		if f.Load != g.Load || f.Max != g.Max || f.Rate != g.Rate {
			b |= load
		}
		if f.Shifts != g.Shifts {
			b |= shifts
		}
		if f.Basis != g.Basis || !slices.Equal(f.Notes, g.Notes) {
			b |= evidence
		}
	}
	if len(index) > 0 {
		b |= paths
	}
	if b == 0 && (less.Candidate != full.Candidate || less.code != 0) {
		b |= evidence
	}
	return b
}

type reference struct {
	equal, different, held, invalid int
	reviewOnly                      int
	impact                          flags
}

func (r reference) n() int { return r.equal + r.different + r.held + r.invalid }

func (r *reference) add(full, less result) error {
	if less.code != 0 && less.code != 1 && less.code != 3 {
		return errors.New("unexpected parameter rejection on shortened table")
	}
	r.impact |= differences(full, less)
	switch {
	case less.code == 1:
		r.invalid++
	case less.code == 3:
		r.held++
	case full.Candidate == less.Candidate:
		if full.bundle != nil && !bytes.Equal(full.bundle, less.bundle) {
			return errors.New("equal digest but different exported bytes")
		}
		r.equal++
	default:
		if bytes.Equal(full.bundle, less.bundle) {
			return errors.New("changed digest without changed archive")
		}
		r.different++
	}
	if len(full.After) == 1 && len(less.After) == 1 {
		a, b := full.After[0], less.After[0]
		if a.Scene == b.Scene && a.Review != b.Review {
			r.reviewOnly++
		}
	}
	return nil
}

func (r reference) answer(full result, shapes int) (string, flags) {
	switch {
	case full.code == 3:
		return "deferred", 0
	case shapes > 32:
		return "limited", 0
	case r.equal == r.n():
		return "stable", 0
	default:
		return "changed", r.impact
	}
}

// Fixed labels are intentionally separate from the report-derived reference.
var manual = map[string]flags{
	"A02": paths | evidence | insufficient,
	"A03": load,
	"A04": shifts,
	"A06": load,
	"B02": paths | order | evidence,
	"B03": paths | order | load | evidence,
	"B05": paths | evidence,
	"B06": insufficient,
}

type observation struct {
	spec                                     trial
	ref                                      reference
	state, actual, normalStatus, finalStatus string
	want, got                                flags
	code                                     int
	wrote                                    bool
	issues                                   []string
}

func (o *observation) expect(ok bool, why string) {
	if !ok {
		o.issues = append(o.issues, why)
	}
}

func (h session) exercise(ctx context.Context) (observation, result, error) {
	t := h.spec
	o := observation{spec: t}
	full, err := h.call(ctx, -1, false)
	if err != nil {
		return o, full, err
	}
	o.normalStatus = full.Status
	if full.code == 1 {
		o.normalStatus = "invalid"
	}
	o.expect(o.normalStatus == t.normal, "normal decision")
	if t.equal >= 0 {
		if full.code != 0 && full.code != 3 || len(h.src.orders) != len(t.items) {
			return o, full, errors.New("incomplete whole-batch control")
		}
		for i := range h.src.orders {
			less, e := h.call(ctx, i, false)
			if e != nil {
				return o, full, e
			}
			if e = o.ref.add(full, less); e != nil {
				return o, full, e
			}
		}
		o.state, o.want = o.ref.answer(full, t.structures())
		o.expect(o.ref.n() == len(t.items) && o.ref.equal == t.equal, "manual deletion counts")
		o.expect(o.state == t.state && o.want == manual[t.id], "manual state or categories")
		// A changed but still exportable candidate is different from a
		// held comparison and from an input that can no longer be adapted.
		changed := map[string]int{"A03": 3, "A04": 6, "A06": 4}[t.id]
		rejected := map[string]int{"B06": 9}[t.id]
		o.expect(o.ref.different == changed && o.ref.invalid == rejected &&
			o.ref.held == len(t.items)-t.equal-changed-rejected, "deletion outcome breakdown")
		if t.id == "A03" {
			o.expect(o.ref.reviewOnly == 3, "expected three review-only changes")
		}
	} else {
		o.state = t.state
	}
	got, e := h.call(ctx, -1, true)
	if e != nil {
		return o, full, e
	}
	o.code, o.finalStatus, o.wrote = got.code, got.Status, got.bundle != nil
	if got.code == 1 || got.code == 2 {
		o.actual = "invalid"
		if got.code == 2 {
			o.actual = "usage"
		}
		o.finalStatus = o.actual
	} else {
		o.actual, o.got, err = summary(got.Sensitivity)
		if err != nil {
			return o, full, err
		}
		o.expect(reflect.DeepEqual(got.facts, full.facts), "full batch facts changed")
		if o.state == "deferred" || o.state == "stable" {
			o.expect(slices.Equal(got.Reasons, full.Reasons), "original reasons changed")
		}
	}
	o.expect(o.actual == o.state, "state")
	o.expect(o.want == o.got, "sensitivity categories")
	switch o.state {
	case "usage":
		o.expect(got.code == 2 && !o.wrote, "expected parameter error")
	case "invalid":
		o.expect(full.code == 1 && got.code == 1 && !o.wrote, "invalid input accepted")
	case "stable":
		o.expect(got.code == 0 && o.wrote && got.Status == full.Status && bytes.Equal(got.bundle, full.bundle), "stable candidate differs")
	default:
		o.expect(got.code == 3 && got.Status == "review" && !o.wrote, "expected hold without ZIP")
	}
	return o, full, nil
}

func measure(bin string) ([]observation, error) {
	dir, err := os.MkdirTemp("", "ouroboros-dropcheck-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	bases := map[string]result{}
	var rows []observation
	for _, spec := range design() {
		h, err := prepare(dir, bin, spec, bases[spec.base])
		if err != nil {
			return nil, err
		}
		row, base, err := h.exercise(ctx)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", spec.id, err)
		}
		bases[spec.id] = base
		rows = append(rows, row)
	}
	return rows, nil
}
