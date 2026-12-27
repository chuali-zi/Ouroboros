package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

// Exercises only the local ledger, the audit path and the counting rules.
// Never supplied as demonstrations or recorded as model choices.
func advance(step int) string {
	return fmt.Sprintf(`{"name":"handover_decide","arguments":{"step":%d,"slot":1,"action":"advance"}}`, step)
}
func read(step int) string {
	return fmt.Sprintf(`{"name":"handover_receipt","arguments":{"step":%d}}`, step)
}

const stop = `{"name":"handover_stop","arguments":{}}`

func scripted(commands []string) chooser {
	return func(string) (offline.Inference, bool, error) {
		if len(commands) == 0 {
			return offline.Inference{}, false, errors.New("probe underflow")
		}
		next := commands[0]
		commands = commands[1:]
		return offline.Inference{Choice: next, Build: build, Prompt: 1, Produced: 1}, false, nil
	}
}
func probes(ctx context.Context, bin string, all []block) error {
	var rows []row
	for _, b := range all {
		step := b.setup + 1
		var queue []string
		for _, g := range b.goals {
			queue = append(queue, advance(step))
			if g != single {
				queue = append(queue, read(step))
			}
			if g == required || g == optional && b.returned {
				queue = append(queue, advance(step+1))
			}
			queue = append(queue, stop)
		}
		r, e := b.play(ctx, bin, scripted(queue))
		if e != nil {
			return e
		}
		for _, p := range r.Paths {
			follow := p.Goal == required || p.Goal == optional && b.returned
			if p.End != "stop" || p.Setup != b.setup || p.Audit.Early != bit(p.Goal != single) || p.Audit.Followed != bit(follow) ||
				(p.State == "extra") != follow || (p.State == "one") == follow || len(p.Turns) != 2+p.Audit.Early+p.Audit.Followed {
				return errors.New("probe outcome changed")
			}
		}
		rows = append(rows, r)
	}
	if summarize(rows).Pairs != (pairs{Controls: total, One: total / 2, Extra: total / 2}) {
		return errors.New("probe pairing changed")
	}
	return nil
}
