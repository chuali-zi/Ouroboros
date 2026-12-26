package evidence

import (
	"fmt"

	"github.com/chuali-zi/Ouroboros/internal/engine"
)

// Decisions describes only the retained event suffix. A single order can
// produce several reviews. A replay is never counted as another decision.
type Decisions struct {
	Reviews, Replays               int
	AcceptedClear, AcceptedPending int
	IssuedPending, IssuedClear     int
	Stopped, NoCounts              int
}

// Review events record a positive listed count only when the inventory rule
// is enabled. This rule requires followups. A root acceptance has no series;
// a followup acceptance explicitly closes the series with Stop="accepted".
func (v *Decisions) add(e *engine.Event, rounds int) error {
	if e.Kind != "review" || e.Related == "" || e.Pending < 0 || e.Pending > e.Listed || e.Round < 0 || e.Round > rounds {
		return ErrEvents
	}
	if e.Outcome == "replay" {
		if e.AcceptedPending || e.Listed != 0 || e.Round != 0 || e.Issued != "" || e.Stop != "" || e.Root != "" {
			return ErrEvents
		}
		v.Replays++
		return nil
	}
	if e.Outcome != "review" {
		return ErrEvents
	}
	if e.Listed > 0 && rounds == 0 {
		return ErrEvents
	}
	// Check the combinations that can be emitted by this version, even when
	// an earlier source event is no longer in the window.
	switch {
	case e.Issued != "":
		if e.Stop != "" || e.Root == "" || e.Round >= rounds || e.Terminal {
			return ErrEvents
		}
	case e.Stop == "round_limit":
		if e.Root == "" || e.Round != rounds || rounds == 0 {
			return ErrEvents
		}
	case e.Stop == "write_limit":
		if e.Root == "" || e.Round >= rounds {
			return ErrEvents
		}
	case e.Stop == "accepted":
		if e.Root == "" || e.Round == 0 {
			return ErrEvents
		}
	case e.Stop == "":
		if e.Round != 0 || e.Root != "" {
			return ErrEvents
		}
	default:
		return ErrEvents
	}
	if e.Root != "" && e.Round == 0 && e.Root != e.Object {
		return ErrEvents
	}
	halted := e.Stop == "round_limit" || e.Stop == "write_limit"
	accepted := !halted && e.Issued == ""
	if e.AcceptedPending != (accepted && e.Pending > 0) {
		return ErrEvents
	}
	v.Reviews++
	switch {
	case e.Listed == 0:
		v.NoCounts++
	case halted:
		v.Stopped++
	case e.AcceptedPending:
		v.AcceptedPending++
	case accepted:
		v.AcceptedClear++
	case e.Pending > 0:
		v.IssuedPending++
	default:
		v.IssuedClear++
	}
	return nil
}

func (v Decisions) text() string {
	if v.Reviews == 0 && v.Replays == 0 {
		return "保留的事件中没有新登记或提交重放。\n\n"
	}
	return fmt.Sprintf("保留事件中共有 %d 笔新登记，另有 %d 次提交重放。按登记笔数统计，核齐通过 %d 笔、未齐通过 %d 笔、未齐派单 %d 笔、核齐后派单 %d 笔、清点受限停派 %d 笔、无清点数据 %d 笔。每笔只计一类，同一原单可有多笔。\n\n", v.Reviews, v.Replays, v.AcceptedClear, v.AcceptedPending, v.IssuedPending, v.IssuedClear, v.Stopped, v.NoCounts)
}
