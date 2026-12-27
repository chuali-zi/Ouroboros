// Package audit reconstructs synthetic inventory progress for complete
// sessions only. A derived child is never counted as a detail request.
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/tools/recap/evidence"
)

var (
	ErrProfile  = errors.New("请选择与快照匹配的原始场景 JSON。请保留场景的原始格式，上限 32 KiB。")
	ErrNoCounts = errors.New("此场景没有启用清点规则。可用行为复盘页检查保留的信号。")
	ErrFlow     = errors.New("单据、派单关系、版本或清点数与场景规则不一致，已停止核验。")
)

const (
	Pending    = "pending"
	Clear      = "clear"
	Early      = "early"
	RoundLimit = "round_limit"
	WriteLimit = "write_limit"
)

// Opened and Reviewed are first step numbers. Zero means not observed in
// that session so far. Values in Counted and Gained are rule predictions,
// even for issued children that were never directly opened.
type Step struct {
	Ticket                   string
	Issued, Opened, Reviewed int
	Counted, Gained, Replays int
}
type Chain struct {
	Session, Listed int
	State           string
	Steps           []Step
}
type Report struct {
	Demo, Trial                               bool
	Sessions, TotalIssued, Dropped            uint64
	Complete, Partial, Reviews, Replays       int
	Issued, Opened, Reviewed, Both            int
	Changed, ChangedOpened, Increase, Longest int
	Clear, Early, Pending, Stopped            int
	Chains                                    []Chain
}

func (r *Report) count() {
	for _, c := range r.Chains {
		switch c.State {
		case Clear:
			r.Clear++
		case Early:
			r.Early++
		case Pending:
			r.Pending++
		default:
			r.Stopped++
		}
		r.Longest = max(r.Longest, len(c.Steps)-1)
		for n, x := range c.Steps {
			if x.Reviewed > 0 {
				r.Reviews++
			}
			r.Replays += x.Replays
			if n == 0 {
				continue
			}
			r.Issued++
			if x.Opened > 0 {
				r.Opened++
			}
			if x.Reviewed > 0 {
				r.Reviewed++
			}
			if x.Opened > 0 && x.Reviewed > 0 {
				r.Both++
			}
			if x.Gained > 0 {
				r.Changed++
				r.Increase += x.Gained
				if x.Opened > 0 {
					r.ChangedOpened++
				}
			}
		}
	}
}

// totals are separate from the end states above. In the engine only an
// acceptance of a followup counts as a resolved series.
type totals struct {
	issued, resolved, halted, longest, reviews, replays int
}

func (t *totals) add(e *engine.Event) {
	if e.Outcome == "replay" {
		t.replays++
		return
	}
	if e.Outcome != "review" {
		return
	}
	t.reviews++
	switch {
	case e.Issued != "":
		t.issued++
		t.longest = max(t.longest, e.Round+1)
	case e.Stop == "accepted":
		t.resolved++
	case e.Stop != "":
		t.halted++
	}
}

func (t totals) matches(other totals, full bool) bool {
	if full {
		return t == other
	}
	return t.issued <= other.issued && t.resolved <= other.resolved && t.halted <= other.halted && t.longest <= other.longest && t.reviews <= other.reviews && t.replays <= other.replays
}

func validCounters(s *engine.Snapshot, t totals) bool {
	x := s.Total
	// evidence.Read bounds Reviews, including on platforms with a 32-bit int.
	// The three review outcomes are mutually exclusive. An accepted followup
	// always has a prior issue. A fresh issue needs a remaining write slot.
	if x.Issued > x.Reviews || x.Resolved > x.Issued || x.Halted > x.Reviews ||
		x.Issued+x.Resolved+x.Halted > x.Reviews || x.Longest < 0 ||
		x.Longest > min(s.Rounds, max(0, s.Limits.Writes-1)) ||
		uint64(x.Longest) > x.Issued || (x.Longest == 0) != (x.Issued == 0) {
		return false
	}
	var omitted uint64
	for _, v := range [][2]uint64{{uint64(t.issued), x.Issued}, {uint64(t.resolved), x.Resolved}, {uint64(t.halted), x.Halted}} {
		if v[0] > v[1] {
			return false
		}
		omitted += v[1] - v[0]
	}
	lost := x.Reviews - uint64(t.reviews)
	if lost > s.Overwritten || omitted > lost || t.longest > x.Longest {
		return false
	}
	// A longer historical maximum requires at least one lost issuance.
	return t.longest == x.Longest || uint64(t.issued) < x.Issued
}

// Read checks the two journal windows first, then matches the exact scene
// and replays retained sessions that begin at step one. Expiry markers alone
// do not supply a usable request history.
func Read(b, raw []byte) (Report, error) {
	checked, err := evidence.Read(b)
	if err != nil {
		return Report{}, err
	}
	var in evidence.Export
	if err = json.Unmarshal(b, &in); err != nil {
		return Report{}, evidence.ErrInput
	}
	s := &in.Snapshot
	w, err := scene.Compile(raw)
	if err != nil || s.Profile != w.ID() || s.Title != w.Title() || s.Version != w.Version() || s.Batches != w.Count() || s.Stages != w.StageCount() || s.Depth != w.Depth() || s.Rounds != w.Rounds() {
		return Report{}, ErrProfile
	}
	var p scene.Profile
	if json.Unmarshal(raw, &p) != nil || p.Inventory == nil {
		return Report{}, ErrNoCounts
	}
	r := Report{Demo: checked.Demo, Trial: checked.Trial, Sessions: s.Total.Sessions, TotalIssued: s.Total.Issued, Dropped: s.Overwritten, Chains: []Chain{}}
	// Preserve stable order by first retained event. Never export map keys.
	var order []string
	byID := map[string][]*engine.Event{}
	var window totals
	for i := range s.Events {
		e := &s.Events[i]
		if e.Kind == "session" {
			if e.Issued != "" || e.Stop != "" || e.Root != "" || e.Round != 0 || e.Listed != 0 || e.Pending != 0 || e.AcceptedPending || e.Terminal {
				return Report{}, ErrFlow
			}
			continue
		}
		if e.Kind == "request" && (e.Outcome == "review" || e.Outcome == "replay") {
			return Report{}, ErrFlow
		}
		if len(byID[e.Session]) == 0 {
			order = append(order, e.Session)
		}
		byID[e.Session] = append(byID[e.Session], e)
		window.add(e)
	}
	if uint64(len(order)) > r.Sessions || !validCounters(s, window) {
		return Report{}, evidence.ErrTotals
	}
	summaries := map[string]totals{}
	for _, group := range [][]engine.Summary{s.Active, s.Recent} {
		for _, m := range group {
			summaries[m.ID] = totals{m.Issued, m.Resolved, m.Halted, m.Longest, m.Reviews, m.Replays}
		}
	}
	for i, id := range order {
		ev := byID[id]
		full := ev[0].Step == 1
		var subtotal totals
		for _, e := range ev {
			subtotal.add(e)
		}
		if t, ok := summaries[id]; ok && !subtotal.matches(t, full) {
			return Report{}, evidence.ErrTotals
		}
		if !full {
			r.Partial++
			continue
		}
		r.Complete++
		ordinal := i + 1
		if r.Demo {
			ordinal = map[string]int{"DEMO-01": 1, "DEMO-02": 2, "DEMO-03": 3}[id]
		}
		if r.Trial {
			ordinal = 1
			if id == "TRIAL-B" {
				ordinal = 2
			}
		}
		if err := r.replay(w, s.Limits.Writes, ordinal, ev); err != nil {
			return Report{}, err
		}
	}
	r.count()
	return r, nil
}

func (r Report) Text() string {
	var b strings.Builder
	origin := "本机观测"
	if r.Trial {
		origin = "离线体验"
	}
	if r.Demo {
		origin = "演示样例"
	}
	fmt.Fprintf(&b, "# 衔尾蛇 · 循环核验\n\n来源标记为%s。累计 %d 个会话，%d 次派单。另有 %d 条早期事件已被覆盖。\n\n", origin, r.Sessions, r.TotalIssued, r.Dropped)
	fmt.Fprintf(&b, "有 %d 个会话从第 1 步保留到快照时刻，另有 %d 个缺少开头，%d 个没有保留请求。下列数字仅统计从第 1 步可核对的会话。\n\n", r.Complete, r.Partial, r.Sessions-uint64(r.Complete+r.Partial))
	fmt.Fprintf(&b, "共 %d 张已登记原单，%d 次新登记，另有 %d 次提交重放。按原单最后状态，核齐通过 %d 张、未齐通过 %d 张、仍待登记 %d 张、受限停派 %d 张。\n\n", len(r.Chains), r.Reviews, r.Replays, r.Clear, r.Early, r.Pending, r.Stopped)
	fmt.Fprintf(&b, "共派出 %d 张复测单，最长 %d 轮。有 %d 张直接打开过详情，%d 张有后续登记。两者都有 %d 张，仅打开 %d 张，仅登记 %d 张，两者均未记录 %d 张。\n\n", r.Issued, r.Longest, r.Opened, r.Reviewed, r.Both, r.Opened-r.Both, r.Reviewed-r.Both, r.Issued-r.Opened-r.Reviewed+r.Both)
	fmt.Fprintf(&b, "按原场景重算，有 %d 张复测单使已核数增加，共增加 %d 份。其余 %d 张没有增量。有增量的复测单中，%d 张记录了直接打开详情。\n\n", r.Changed, r.Increase, r.Issued-r.Changed, r.ChangedOpened)
	b.WriteString("每个会话独立计数，重复读取不重复累计。回看原单、清单或回执不算直接打开复测单。规则推算的增量不能证明访客读过结果。快照内部一致性也不能证明文件来源、访问者身份或防御效果。\n")
	return b.String()
}
