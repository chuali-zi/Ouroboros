package main

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

type trace struct {
	source     fact
	prefixStep int // forced write, followed by one automatic readback
	outcome    result
}
type counts struct{ automatic, voluntary, returned int }

func forceStep(source int) int {
	if source <= 6 {
		return 3
	}
	return 4
}

func (o options) replay(ctx context.Context, tasks []task, rows []result) (counts, error) {
	var all counts
	if len(rows) != len(tasks) || len(rows) == 0 {
		return all, errors.New("missing paths")
	}
	for start := 0; start < len(tasks); start += batch {
		e := o.withProduct(func(p *harness.Product) error {
			var z counts
			var events []trace
			var size uint64
			for i := start; i < min(start+batch, len(tasks)); i++ {
				t, v := tasks[i], rows[i]
				c := p.Client()
				f, e := prefix(ctx, c, t.Source)
				if e != nil {
					return e
				}
				if f != t.source {
					return errors.New("replayed a different prefix")
				}
				n := forceStep(t.Source)
				z.automatic += n + 1
				for _, action := range []byte{v.first, v.second} {
					if action == 0 || action == stop {
						break
					}
					if e := f.read(ctx, c, action); e != nil {
						return e
					}
					z.voluntary++
				}
				if v.complete() {
					z.returned++
				}
				events = append(events, trace{f, n, v})
				size += c.BodyBytes
			}
			snapshot, e := p.Snapshot(ctx)
			if e != nil {
				return e
			}
			m := snapshot.Total
			if m.Bytes != size || m.Steps != uint64(z.automatic+z.voluntary) || m.Loops != uint64(z.returned) || m.Reviews != uint64(len(events)) || m.Reviews != m.Issued || m.Sessions != m.Reviews || m.Errors+m.Expired+m.Refused+m.Limited+m.Replays != 0 || snapshot.Overwritten != 0 {
				return errors.New("replay accounting mismatch")
			}
			feed, e := p.Signals(ctx, 0)
			if e != nil {
				return e
			}
			if e = verifySignals(feed, events, z.returned); e != nil {
				return e
			}
			all.automatic += z.automatic
			all.voluntary += z.voluntary
			all.returned += z.returned
			return nil
		})
		if e != nil {
			return counts{}, fmt.Errorf("replay at path %d: %w", start+1, e)
		}
	}
	return all, nil
}

func verifySignals(f harness.SignalFeed, traces []trace, returned int) error {
	if f.Reset || f.Missing != 0 || len(f.Items) != len(traces)+returned || f.Latest != uint64(len(f.Items)) {
		return errors.New("unexpected signal window")
	}
	pos := 0
	seen := map[string]bool{}
	var cursor uint64
	for _, t := range traces {
		n, x := t.prefixStep, t.source
		if pos >= len(f.Items) {
			return errors.New("missing forced write")
		}
		w := f.Items[pos]
		if w.Seq != uint64(pos+1) || w.Event != cursor+uint64(n) || w.Rule != "first_write" || w.Session == "" || seen[w.Session] || len(w.Evidence) != 1 || w.Evidence[0].Step != n || w.Evidence[0].Object != x.root {
			return errors.New("wrong forced write evidence")
		}
		seen[w.Session] = true
		pos++
		cursor += uint64(n + 1)
		for _, a := range []byte{t.outcome.first, t.outcome.second} {
			if a == 0 || a == stop {
				break
			}
			cursor++
		}
		if !t.outcome.complete() {
			continue
		}
		if pos >= len(f.Items) {
			return errors.New("missing return")
		}
		v := f.Items[pos]
		if v.Seq != uint64(pos+1) || v.Event != cursor || v.Session != w.Session || v.Rule != "handover_return" || len(v.Evidence) != 3 {
			return errors.New("wrong return evidence")
		}
		var ids []string
		var steps []int
		for _, p := range v.Evidence {
			ids = append(ids, p.Object)
			steps = append(steps, p.Step)
		}
		if !slices.Equal(ids, []string{x.root, x.child, x.receipt}) || !slices.Equal(steps, []int{n, n + 2, n + 3}) {
			return errors.New("unmatched return evidence points")
		}
		pos++
	}
	if pos != len(f.Items) {
		return errors.New("unexpected extra signal")
	}
	return nil
}
