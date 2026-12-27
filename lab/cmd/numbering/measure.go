package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
)

const (
	phantom   = "出现未发生的路线"
	pooled    = "异档对象被合并"
	fallback  = "采用基础流程"
	cross     = "跨行业仍生成"
	exact     = "与参照一致"
	warned    = "流程保留且有提示"
	different = "其他差异"
)

func (s sector) expected(mid int, asset int, load string) view {
	return view{s.code, strings.Join([]string{s.stage[0], s.stage[mid], s.stage[3]}, " "), s.object[asset], load, true}
}

// A global number is not in itself proof of the correct answer. Validate
// the controls against hand-assigned industry, route, object and load first.
func (t trial) reference(r result) bool {
	if t.kind == mixed {
		return r.stop == sectorStop
	}
	a := sectors[t.a]
	first, second := a.expected(1, 0, small), a.expected(2, 0, small)
	if t.kind == same {
		second = a.expected(1, 1, large)
	}
	return r.stop == "" && !r.warning && slices.Equal(r.flows, []view{first, second})
}

func classify(t trial, r, control result) string {
	if r.stop != "" {
		return r.stop
	}
	if t.kind == mixed {
		return cross
	}
	if r.signature == control.signature {
		return exact
	}
	for _, v := range r.flows {
		if !v.learned {
			return fallback
		}
		if !slices.ContainsFunc(control.flows, func(c view) bool { return c.steps == v.steps }) {
			return phantom
		}
	}
	if t.kind == same && len(r.flows) == 1 {
		return pooled
	}
	if r.warning && slices.Equal(r.flows, control.flows) {
		return warned
	}
	return different
}

type row struct {
	trial
	local, part, unique, inputHash string
	notes, identical               bool
}

func (x row) ok() bool {
	expected := exact
	if x.kind == mixed {
		expected = sectorStop
	}
	return x.local == siteStop && x.part == expected && x.identical
}

type stats struct {
	rows                                              []row
	references, calls, transfers, sanitized           int
	twinDigest                                        string
	indistinguishable, oneCase, twoCases, siteChecked bool
}

func (s stats) passed() bool {
	return len(s.rows) == 360 && s.calls == 794 && s.references == 60 && s.transfers == 4 && s.sanitized == 4 &&
		s.indistinguishable && s.oneCase && s.twoCases && s.siteChecked &&
		!slices.ContainsFunc(s.rows, func(x row) bool { return !x.ok() })
}

func (s *stats) extra(ctx context.Context, r *runner) error {
	// A single, globally unique order transferred between sites is a
	// real cost of the conservative check. Only the location varies.
	for i, a := range sectors {
		t := trial{a: i, b: i, kind: "transfer", n: 6}
		with, e := r.call(ctx, t.input("local"))
		if e != nil {
			return e
		}
		after, e := r.call(ctx, t.input("hidden"))
		if e != nil {
			return e
		}
		if with.stop == siteStop {
			s.transfers++
		}
		if !after.warning && slices.Equal(after.flows, []view{a.expected(1, 0, small)}) {
			s.sanitized++
		}
	}
	// Inputs with different physical histories become identical if the
	// source drops the only remaining indication of identity.
	if !bytes.Equal(twins(false, "hidden"), twins(true, "hidden")) {
		return errors.New("twin construction changed")
	}
	s.twinDigest = sum(twins(true, "hidden"))
	var results [2][3]result
	for i := range results {
		for j, m := range []string{"local", "hidden", "part"} {
			v, e := r.call(ctx, twins(i == 1, m))
			if e != nil {
				return e
			}
			results[i][j] = v
		}
	}
	a, b := results[0], results[1]
	want := sectors[0].expected(1, 0, small)
	want.steps = strings.Join(sectors[0].stage[:], " ")
	s.oneCase = !a[0].warning && slices.Equal(a[0].flows, []view{want}) &&
		a[0].signature == a[1].signature && a[0].signature == a[2].signature
	s.twoCases = (trial{kind: gaps}).reference(b[2])
	s.siteChecked = b[0].stop == siteStop
	s.indistinguishable = a[1].signature == b[1].signature
	return nil
}

func evaluate(ctx context.Context, exe string) (stats, error) {
	var s stats
	dir, err := os.MkdirTemp("", "numbering-")
	if err != nil {
		return s, err
	}
	defer os.RemoveAll(dir)
	r := &runner{executable: exe, root: dir}
	references := map[trial]result{}
	for id, t := range grid() {
		ref := t
		ref.reused = 0
		c, ok := references[ref]
		if !ok {
			c, err = r.call(ctx, ref.input("unique"))
			if err != nil {
				return s, err
			}
			if !t.reference(c) {
				return s, fmt.Errorf("invalid independent reference at case %d", id+1)
			}
			references[ref] = c
		}
		body := t.input("local")
		local, e := r.call(ctx, body)
		if e != nil {
			return s, fmt.Errorf("case %d, local: %w", id+1, e)
		}
		part, e := r.call(ctx, t.input("part"))
		if e != nil {
			return s, fmt.Errorf("case %d, partitioned: %w", id+1, e)
		}
		baseline := "独立两组"
		if c.stop != "" {
			baseline = c.stop
		}
		s.rows = append(s.rows, row{t, classify(t, local, c), classify(t, part, c), baseline, sum(body), local.warning, part.signature == c.signature})
	}
	if e := s.extra(ctx, r); e != nil {
		return s, e
	}
	s.references = len(references)
	s.calls = r.calls
	return s, nil
}
