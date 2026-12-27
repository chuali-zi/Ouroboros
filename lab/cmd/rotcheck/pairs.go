package main

import (
	"context"
	"errors"
	"fmt"
)

type block struct {
	first, second, third  job
	moves, added, dropped int
}
type paired struct {
	profile, label, line string
	number, per, stages  int
	arms                 [3]block
}

// Test job, successor, then inspect the next new job. Alternate test
// and washout jobs to reset the carried effect between interventions.
func (s *script) pair(slot, backs int) block {
	start := len(s.history)
	b := block{first: s.job(slot)}
	for i := 0; i < backs; i++ {
		for s.job(slot).Stage == 1 {
			s.decide(slot, false)
		}
		if b.first.Total > s.profile.Per {
			s.decide(slot, false)
		}
		s.decide(slot, true)
	}
	finish := func() receipt {
		for {
			r := s.decide(slot, false)
			if r.Kind == "archive" {
				return r
			}
		}
	}
	first := finish()
	b.second = first.After
	s.expect(fmt.Sprintf("read %d", first.Step), "ok", first.Step)
	s.expect(fmt.Sprintf("%d %d advance", first.Step, slot), "replayed", first.Step)
	last := finish()
	b.third = last.After
	read := fmt.Sprintf("read %d", first.Step)
	if last.Step-first.Step >= 8 {
		s.expect(read, "expired", 0)
	} else {
		s.expect(read, "ok", first.Step)
	}
	b.moves = last.Step - start
	for _, r := range s.history[start:] {
		b.added += r.Added
		if r.Kind == "return" {
			b.dropped += r.Before.Checked
		}
	}
	return b
}

// An independent aggregate identity also checks the command-by-command
// reference. A repeated return adds rework but never a second carry.
func (x paired) check() error {
	base := x.arms[0]
	total, c := base.first.Total, x.per
	rounds := func(n int) int { return (n + c - 1) / c }
	extra, discard := 0, 0
	if total > c {
		extra, discard = 1, c
	}
	if base.first.Carried || base.second.Carried || base.third.Carried || base.first.Stage != 1 || base.first.Checked != 0 {
		return errors.New("unclean comparison start")
	}
	for backs, b := range x.arms {
		expected := base.second
		if backs > 0 {
			expected.Total++
			expected.Carried = true
		}
		added := x.stages*(total+expected.Total) + backs*(total+discard)
		moves := x.stages*(rounds(total)+rounds(expected.Total)) + backs*(rounds(total)+extra+1)
		if b.first != base.first || b.third != base.third || b.second != expected || b.second.Source != b.first.ID ||
			b.third.Source != b.second.ID || b.dropped != backs*discard || b.added != added || b.moves != moves {
			return fmt.Errorf("pair %d, %d returns: unexpected successor, reset or accounting", x.number, backs)
		}
	}
	return nil
}

func pairs(ctx context.Context, binary string, p scenario) ([]paired, error) {
	var rows []paired
	for i, name := range p.Lines {
		trials := make([]paired, p.Max)
		for j := range trials {
			trials[j] = paired{profile: p.Profile, label: p.label, line: name, number: j + 1, per: p.Per, stages: len(p.Stages)}
		}
		for backs := 0; backs <= 2; backs++ {
			s := begin(p, 1024)
			for j := range trials {
				trials[j].arms[backs] = s.pair(i+1, backs)
			}
			s.stop()
			if e := s.run(ctx, binary); e != nil {
				return nil, fmt.Errorf("slot %d, %d returns: %w", i+1, backs, e)
			}
		}
		start, next := map[int]bool{}, map[int]bool{}
		for j, x := range trials {
			if e := x.check(); e != nil {
				return nil, e
			}
			if j != 0 {
				start[x.arms[0].first.Total] = true
				next[x.arms[0].second.Total] = true
			}
		}
		for total := 1; total < p.Max; total++ {
			if !start[total] || !next[total] {
				return nil, errors.New("incomplete cycle phase coverage")
			}
		}
		rows = append(rows, trials...)
	}
	return rows, nil
}
