package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"time"
)

type row struct {
	drop                   mask
	batch                  string
	now, risk              impact
	status, checked, state string
	different, tried       int
}

// Both fixture variants run through the CLI. The minimized public object
// must reproduce the entire control, including match and reason messages.
func (s *session) pair(tables [2]table, m mask, checked bool) (result, impact, error) {
	var plain result
	var change impact
	for i, t := range tables {
		r, err := s.call(t, m, checked)
		if err != nil {
			return result{}, 0, err
		}
		c, err := r.validate(s.base, m, checked)
		if err != nil {
			return result{}, 0, err
		}
		if i == 0 {
			plain, change = r, c
			continue
		}
		if !bytes.Equal(plain.public, r.public) || !bytes.Equal(plain.zip, r.zip) || change != c {
			return result{}, 0, errors.New("minimized table does not reproduce the control report and ZIP")
		}
	}
	return plain, change, nil
}

func (s *session) observe(tables [2]table, m mask) (row, error) {
	a, k, err := s.pair(tables, m, false)
	if err != nil {
		return row{}, fmt.Errorf("normal: %w", err)
	}
	b, _, err := s.pair(tables, m, true)
	if err != nil {
		return row{}, fmt.Errorf("checked: %w", err)
	}
	if !reflect.DeepEqual(a.facts, b.facts) {
		return row{}, errors.New("checking changed current candidate or business facts")
	}
	return row{drop: m, batch: a.Candidate, now: k, risk: b.risk, status: a.Status, checked: b.Status, state: b.state}, nil
}

// Cross-check the warnings for the full table and every 11-order table
// using the measured ordinary outcomes for the very next physical deletion.
// The 10-order tables lack physical successors in this study.
func link(rows []row) error {
	next := map[mask]row{}
	digests := map[impact]string{}
	for _, r := range rows {
		if _, ok := next[r.drop]; ok {
			return errors.New("repeated drop set")
		}
		next[r.drop] = r
		if old, ok := digests[r.now]; ok && old != r.batch {
			return errors.New("inconsistent batches within one outcome")
		}
		digests[r.now] = r.batch
	}
	if len(next) != 79 || len(digests) != 3 || digests[shift] == digests[route] || digests[shift] == digests[intact] || digests[route] == digests[intact] {
		return errors.New("incomplete matrix or collapsed outcomes")
	}
	for j, r := range rows {
		if r.drop.size() > 1 {
			continue
		}
		rows[j].different, rows[j].tried = 0, 0
		var hints impact
		for k := 0; k < orders; k++ {
			if r.drop.has(k) {
				continue
			}
			t, ok := next[r.drop|(1<<k)]
			if !ok {
				return errors.New("missing physical one-step successor")
			}
			rows[j].tried++
			if t.batch != r.batch || t.status != "same" {
				hints |= t.now
				rows[j].different++
			}
		}
		state := "stable"
		if rows[j].different > 0 {
			state = "changed"
		}
		if rows[j].tried != orders-r.drop.size() || rows[j].different != 3*r.drop.size() || r.state != state || r.risk != hints {
			return fmt.Errorf("%s: next physical omissions contradict warning", r.drop.labels())
		}
	}
	return nil
}

type study struct {
	rows  []row
	calls int
	base  string
}

func measure(bin string) (study, error) {
	var data study
	var tables [2]table
	for i := range tables {
		t, err := load("..", i == 1)
		if err != nil {
			return data, err
		}
		tables[i] = t
	}
	dir, err := os.MkdirTemp("", "ouroboros-paircheck-*")
	if err != nil {
		return data, err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()
	s := session{ctx: ctx, binary: bin, dir: dir}
	base, err := s.call(tables[0], 0, false)
	if err != nil {
		return data, err
	}
	if err := base.initial(); err != nil {
		return data, err
	}
	if err := verifyBase(base); err != nil {
		return data, err
	}
	s.base = base
	data.base = base.Candidate
	if err = os.WriteFile(filepath.Join(dir, "baseline.zip"), base.zip, 0600); err != nil {
		return data, err
	}
	for _, m := range combinations() {
		r, err := s.observe(tables, m)
		if err != nil {
			return data, fmt.Errorf("%s: %w", m.labels(), err)
		}
		data.rows = append(data.rows, r)
	}
	data.calls = s.calls
	if s.calls != 317 {
		return data, errors.New("incomplete invocation count")
	}
	return data, link(data.rows)
}
