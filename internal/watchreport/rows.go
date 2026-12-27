package watchreport

import (
	"fmt"

	"github.com/chuali-zi/Ouroboros/internal/watch"
)

var reasons = map[string]string{
	"invalid":   "参数无效",
	"missing":   "尚无该笔登记",
	"expired":   "已超出回执保留范围",
	"conflict":  "与原登记不一致",
	"gap":       "登记步数不连续",
	"start":     "已在首岗，不能退回",
	"stopped":   "账本已主动结束",
	"exhausted": "登记额度已用尽",
}

var kinds = map[string]string{
	"partial": "部分核对",
	"forward": "进入下一岗",
	"return":  "退回",
	"archive": "归档",
}

type projection struct {
	summary         watch.Summary
	limit, terminal int
	original        map[int]watch.Row
	byStep          map[int]*handoff
	byJob           map[[2]int]*handoff
}

func (p *projection) describe(r watch.Row) (entry, error) {
	x := entry{Line: r.Line, Step: r.Step, Slot: r.Slot, Job: r.Job, Stage: r.Stage}
	s := &p.summary
	if (r.Reason != "") != (r.Event == "refused") ||
		(r.Event != "advance" && (r.Added != 0 || r.NextJob != 0 || r.Carried)) ||
		(r.Qualifies && r.Event != "receipt") || (r.Closes && r.Event != "advance" && r.Event != "return") {
		return x, invalid
	}
	switch r.Event {
	case "advance", "return", "replay", "receipt":
		const maxID = watch.MaxLimit * (watch.MaxLimit + 1)
		if r.Step < 1 || r.Step > p.limit || r.Slot < 1 || r.Slot > watch.MaxLimit || r.Stage < 1 || r.Stage > watch.MaxLimit ||
			r.Job < 1 || r.Job > maxID || r.NextJob < 0 || r.NextJob > maxID || kinds[r.Kind] == "" {
			return x, invalid
		}
		var err error
		if r.Event == "receipt" || r.Event == "replay" {
			err = p.reference(r, &x)
		} else {
			err = p.decide(r, &x)
		}
		return x, err
	}
	if r.Step != 0 || r.Slot != 0 || r.Job != 0 || r.Stage != 0 || r.Kind != "" {
		return x, invalid
	}
	switch r.Event {
	case "plan":
		s.Plans++
		x.Action, x.Effect = "读取计划", "查看合成流程与账本进度"
	case "view":
		s.Views++
		x.Action, x.Effect = "查看进度", "读取当前账本，不增加登记"
	case "stop":
		s.Stops++
		x.Action = "请求结束"
		switch s.Phase {
		case "open":
			s.Phase = "stopped"
			p.terminal = r.Line
			x.Effect = "主动结束，不再接受新登记"
		case "stopped":
			x.Effect = "重复请求，保持已结束"
		case "exhausted":
			x.Effect = "此前已用完额度，状态不变"
		}
	case "refused":
		reason := reasons[r.Reason]
		if reason == "" {
			return x, invalid
		}
		s.Refused++
		x.Action, x.Tone, x.Effect = "未受理", "warn", reason
	default:
		return x, invalid
	}
	return x, nil
}

func (p *projection) reference(r watch.Row, x *entry) error {
	original, ok := p.original[r.Step]
	if !ok || r.Slot != original.Slot || r.Job != original.Job || r.Stage != original.Stage || r.Kind != original.Kind {
		return invalid
	}
	x.Original = original.Line
	if r.Event == "replay" {
		p.summary.Replays++
		x.Action = "原样重放"
		x.Effect = "返回原登记结果（" + kinds[r.Kind] + "），未重复办理"
		return nil
	}
	p.summary.Reads++
	x.Action, x.Tone = "查回执", "read"
	x.Effect = "读到原登记结果（" + kinds[r.Kind] + "）"
	link := p.byStep[r.Step]
	if r.Qualifies != (link != nil && link.Read == 0 && link.Worked == 0) {
		return invalid
	}
	switch {
	case r.Qualifies:
		link.Read = r.Line
		p.summary.Early++
		x.Link = link.Archive
		x.Effect = fmt.Sprintf("办理接续单 %d 前，首次查到归档回执", link.NextJob)
	case link != nil && link.Worked != 0:
		x.Effect = fmt.Sprintf("接续单 %d 已办理，此次回查不计入提前回查", link.NextJob)
	case link != nil:
		x.Effect = "再次查到同一份归档回执，不重复计入提前回查"
	}
	return nil
}

func (p *projection) decide(r watch.Row, x *entry) error {
	s := &p.summary
	if s.Phase != "open" || r.Step != s.Decisions+1 || (r.Kind == "return") != (r.Event == "return") ||
		(r.Event == "advance" && (r.Added < 1 || r.Added > 2)) ||
		(r.Kind != "archive" && (r.NextJob != 0 || r.Carried)) {
		return invalid
	}
	s.Decisions++
	s.Checked += r.Added
	p.original[r.Step] = r
	if s.Decisions == p.limit {
		s.Phase = "exhausted"
		p.terminal = r.Line
	}
	if link := p.byJob[[2]int{r.Slot, r.Job}]; link != nil && link.Worked == 0 {
		if r.Closes != (link.Read != 0) {
			return invalid
		}
		link.Worked = r.Line
		x.Link = link.Archive
		if r.Closes {
			link.Resume = r.Line
			s.Followed++
		}
	} else if r.Closes {
		return invalid
	}
	x.Action, x.Tone = "核对", "work"
	switch r.Kind {
	case "return":
		if r.Stage < 2 {
			return invalid
		}
		s.Returns++
		x.Action, x.Tone = "退回", "warn"
		x.Effect = fmt.Sprintf("退到第 %d 岗，重新核对", r.Stage-1)
	case "partial":
		x.Effect = fmt.Sprintf("核对 %d 份，仍在本岗", r.Added)
	case "forward":
		x.Effect = fmt.Sprintf("核对 %d 份，进入第 %d 岗", r.Added, r.Stage+1)
	case "archive":
		key := [2]int{r.Slot, r.NextJob}
		if r.NextJob <= r.Job || p.byJob[key] != nil {
			return invalid
		}
		s.Archives++
		x.Action, x.Link = "归档", r.Line
		x.Effect = fmt.Sprintf("核对 %d 份，同组生成接续单 %d", r.Added, r.NextJob)
		if r.Carried {
			s.Carried++
			x.Effect += "，加核一份"
		}
		link := &handoff{Chain: watch.Chain{Slot: r.Slot, Job: r.Job, NextJob: r.NextJob, Archive: r.Line, Carried: r.Carried}}
		p.byJob[key] = link
		p.byStep[r.Step] = link
	}
	if r.Closes {
		x.Effect = "接续单首次办理 · " + x.Effect
	}
	return nil
}
