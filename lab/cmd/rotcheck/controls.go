package main

import (
	"context"
	"encoding/json"
	"fmt"
)

// Exercise rejection paths without letting the implementation define
// the expected status. Only the nine explicit decisions advance time.
func boundary(p scenario, limit int) *script {
	s := begin(p, limit)
	s.expect("view", "ok", 0)
	s.expect("read 1", "missing", 0)
	s.expect("1 1 return", "start", 0)
	s.expect("2 1 advance", "gap", 0)
	for _, x := range []string{"read 0", "0 1 advance", "1 0 advance", "1 1 skip", fmt.Sprintf("1 %d advance", len(p.Lines)+1)} {
		s.expect(x, "invalid", 0)
	}
	for n := 1; n <= 8; n++ {
		r := s.decide(1, n == 2)
		if r.Kind == "archive" {
			s.expect(fmt.Sprintf("read %d", n), "ok", n)
			s.expect(fmt.Sprintf("%d 1 advance", n), "replayed", n)
			s.expect(fmt.Sprintf("%d 2 advance", n), "conflict", 0)
		}
	}
	s.expect("1 1 advance", "replayed", 1)
	s.expect("1 1 return", "conflict", 0)
	s.expect("read 1", "ok", 1)
	s.expect("read 9", "missing", 0)
	s.decide(2, false)
	s.expect("read 1", "expired", 0)
	s.expect("1 1 advance", "expired", 0)
	s.expect("read 2", "ok", 2)
	s.expect("2 1 return", "replayed", 2)
	s.expect("2 1 advance", "conflict", 0)
	s.expect("read 9", "ok", 9)
	s.expect("read 10", "missing", 0)
	s.stop()
	s.expect("10 1 advance", s.phase, 0)
	s.expect("view", "ok", 0)
	s.expect("9 2 advance", "replayed", 9)
	s.expect("9 1 advance", "conflict", 0)
	s.expect("read 2", "ok", 2)
	s.expect("read 1", "expired", 0)
	s.expect("plan", "ok", 0)
	s.stop()
	return s
}

func controls(ctx context.Context, binary string, p scenario, counts map[string]int) error {
	for _, limit := range []int{9, 16} {
		s := boundary(p, limit)
		if e := s.run(ctx, binary); e != nil {
			return fmt.Errorf("limit %d: %w", limit, e)
		}
		for _, b := range s.want {
			var x struct{ Status string }
			if e := json.Unmarshal(b, &x); e != nil {
				return e
			}
			counts[x.Status]++
		}
	}
	return nil
}
