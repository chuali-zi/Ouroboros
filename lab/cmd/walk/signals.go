package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

// There are two distinct clients. Only one submits, both perform a readback.
// The check uses public identifiers obtained from the synthetic workflow.
func (t *trial) verifySignals(ctx context.Context, root harness.Receipt) error {
	f, e := t.service.Signals(ctx, t.rep.Signals)
	if e != nil {
		return e
	}
	if t.signalStart.IsZero() {
		t.signalStart = f.Started
	}
	if f.Started.IsZero() || !f.Started.Equal(t.signalStart) || f.Reset || f.Capacity != 256 || f.Missing != 0 || f.Latest != t.rep.Signals+uint64(len(f.Items)) {
		return errors.New("invalid signal cursor")
	}
	expected := map[string]int{"first_write": 1, "document_return": 2, "handover_return": 1}
	if t.rep.Pairs%13 != 1 {
		expected["repeat_order"] = 1
	}
	sizes := map[string]int{"first_write": 1, "document_return": 4, "handover_return": 3, "repeat_order": 2}
	var writer string
	readers := map[string]bool{}
	for j, x := range f.Items {
		if x.Session == "" || x.Seq != t.rep.Signals+uint64(j+1) || x.Event <= t.lastSignalEvent || x.Elapsed < 0 || x.At.Before(f.Started) || expected[x.Rule] < 1 || len(x.Evidence) != sizes[x.Rule] {
			return fmt.Errorf("signal sequence or shape mismatch after pair %d", t.rep.Pairs)
		}
		expected[x.Rule]--
		t.lastSignalEvent = x.Event
		for k, it := range x.Evidence {
			if it.Step < 1 || it.Object == "" || k > 0 && it.Step <= x.Evidence[k-1].Step {
				return errors.New("unordered evidence")
			}
		}
		switch x.Rule {
		case "first_write":
			if j != 0 || x.Evidence[0].Object != root.Ticket {
				return errors.New("first write differs")
			}
			writer = x.Session
		case "document_return":
			if readers[x.Session] || x.Evidence[3].Object != root.Ticket {
				return errors.New("wrong readback source")
			}
			readers[x.Session] = true
		case "handover_return":
			if writer != x.Session || x.Evidence[0].Object != root.Ticket || x.Evidence[2].Object != root.ID {
				return errors.New("wrong handover evidence")
			}
		case "repeat_order":
			if writer != x.Session || x.Evidence[0].Object != root.Ticket || x.Evidence[1].Object != root.Followup {
				return errors.New("wrong order evidence")
			}
		}
	}
	if len(readers) != 2 || !readers[writer] {
		return errors.New("independent clients not distinguished")
	}
	for rule, n := range expected {
		if n != 0 {
			return fmt.Errorf("missing %s", rule)
		}
	}
	t.rep.Signals = f.Latest
	t.rep.SignalLost = f.Latest - min(f.Latest, f.Capacity)
	// Deliberately request the complete retained window from a stale cursor
	// periodically to check loss reporting independently of incremental reads.
	if t.rep.Pairs%53 == 0 {
		old, e := t.service.Signals(ctx, 0)
		if e != nil {
			return e
		}
		if old.Missing != t.rep.SignalLost || old.Latest != f.Latest || len(old.Items) != int(f.Latest-old.Missing) || old.Items[0].Seq != old.Missing+1 {
			return errors.New("incorrect signal rotation")
		}
	}
	return nil
}
