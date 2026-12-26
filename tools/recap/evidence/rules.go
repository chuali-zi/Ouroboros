package evidence

import "github.com/chuali-zi/Ouroboros/internal/engine"

var rules = []struct {
	id, name string
	labels   []string
}{
	{engine.FirstWrite, "首次登记", []string{"新回执"}},
	{engine.FirstReadback, "资料回查", []string{"交接单", "复核联", "下一站", "来源单"}},
	{engine.FirstClosure, "写入闭环", []string{"登记", "读取下游", "回查来源"}},
	{engine.FirstSeries, "连续复测", []string{"首次派单", "再次派单"}},
}

func (j journal) match(s engine.Signal, evicted uint64, limit int) (Finding, error) {
	bad := func() (Finding, error) { return Finding{}, ErrProof }
	kind := -1
	for i, r := range rules {
		if r.id == s.Rule {
			kind = i
			break
		}
	}
	if kind < 0 || len(s.Evidence) != len(rules[kind].labels) {
		return bad()
	}
	var prev int
	var visible uint64
	var matches [4]*engine.Event
	x := Finding{Kind: kind}
	for i, p := range s.Evidence {
		if p.Step <= prev || p.Step > limit || p.Object == "" {
			return bad()
		}
		prev = p.Step
		ev := j.byStep[key{s.Session, p.Step}]
		if ev != nil {
			if ev.Object != p.Object || ev.Code != 200 || ev.Seq <= visible || ev.Seq > s.Event {
				return bad()
			}
			matches[i] = ev
			visible = ev.Seq
			x.Visible++
		} else {
			// Both windows lose only a prefix. A hole inside retained steps or
			// after any visible step is not explained by ordinary rollover.
			if evicted == 0 || visible != 0 || j.first[s.Session] > 0 && p.Step >= j.first[s.Session] {
				return bad()
			}
		}
		x.Path = append(x.Path, Point{p.Step, rules[kind].labels[i], ev != nil})
	}
	if visible == 0 && s.Event > evicted || visible != 0 && visible != s.Event {
		return bad()
	}
	if visible != 0 && !matches[len(x.Path)-1].At.Equal(s.At) {
		return bad()
	}
	a, b, c := matches[0], matches[1], matches[2]
	switch s.Rule {
	case engine.FirstWrite:
		if a != nil && (a.Outcome != "review" || a.Revision != 2) {
			return bad()
		}
	case engine.FirstReadback:
		for i, stage := range []string{"open", "paired", "forward", "source"} {
			ev := matches[i]
			if ev != nil && (ev.TraceStep != stage || ev.TraceStart != s.Evidence[0].Step || ev.Trace != s.Evidence[0].Object) {
				return bad()
			}
		}
	case engine.FirstClosure:
		if a != nil && a.Outcome != "review" || b != nil && b.Handoff == "" || c != nil && c.Closed == "" || a != nil && a.Related != b.Handoff || b != nil && b.Handoff != c.Closed {
			return bad()
		}
	case engine.FirstSeries:
		if a != nil && (a.Outcome != "review" || a.Round != 0 || a.Issued != s.Evidence[1].Object) || b != nil && (b.Outcome != "review" || b.Round != 1 || b.Issued == "" || b.Root != s.Evidence[0].Object) {
			return bad()
		}
	}
	return x, nil
}
