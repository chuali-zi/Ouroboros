package renew

import (
	"bytes"
	"slices"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/intake"
	"github.com/chuali-zi/Ouroboros/internal/renewio"
)

type Options struct {
	// A zero Variant inherits the old one (or 1 without a baseline).
	Variant int
	Events  bool
	// Optional whole-order sensitivity check for complete event inputs.
	Sensitivity bool
	// Drop only explicitly recognized ancillary fields from a closed history.
	Minimize bool
	// Only valid with Events. Non-nil always requires a valid local codebook.
	Mapping []byte
	// Optional full batch digest from a separately trusted local record.
	Expect string
}

type Match struct {
	From    int      `json:"from"`
	To      int      `json:"to"`
	Verdict string   `json:"verdict"`
	Changes []string `json:"changes"`
}

type Report struct {
	Schema       string               `json:"schema"`
	Status       string               `json:"status"`
	Exportable   bool                 `json:"exportable"`
	Source       string               `json:"source"`
	Quality      *intake.Quality      `json:"quality,omitempty"`
	Sensitivity  *Sensitivity         `json:"sensitivity,omitempty"`
	Minimization *intake.Minimization `json:"minimization,omitempty"`
	Reasons      []string             `json:"reasons"`
	Before       []Flow               `json:"before"`
	After        []Flow               `json:"after"`
	Matches      []Match              `json:"matches"`
	BaselineSHA  string               `json:"baseline_sha256"`
	CandidateSHA string               `json:"candidate_sha256"`
}

func equivalent(a, b Flow) bool {
	return a.Industry == b.Industry && a.Assets != generic && b.Assets != generic &&
		a.Process == supported && b.Process == supported &&
		slices.Equal(a.Equipment, b.Equipment) && slices.Equal(a.Stages, b.Stages)
}

// Search the full set in both directions. Removing earlier matches must
// never turn a formerly ambiguous correspondence into a unique one.
func hits(f Flow, set []Flow) []int {
	var out []int
	for _, x := range set {
		if equivalent(f, x) {
			out = append(out, x.Index)
		}
	}
	return out
}

func (r *Report) hold(s string) {
	r.Status = "review"
	if !slices.Contains(r.Reasons, s) {
		r.Reasons = append(r.Reasons, s)
	}
}

func (r *Report) evidence() {
	for _, old := range r.Before {
		if old.Assets == generic || len(old.Notes) > 0 {
			r.hold("旧批次存在对象或覆盖提示，请先复核原有依据。")
		}
		if len(hits(old, r.Before)) > 1 {
			r.hold("旧批次内有多条相同业务路径，无法唯一对应。")
		}
	}
	for _, f := range r.After {
		if f.Process != supported {
			r.hold("目前只有行业基础流程，请补充有序的完整工单。")
		}
		if f.Assets == generic {
			r.hold("目前使用行业通用对象，请补充足够的同类设备工单。")
		}
		if len(f.Notes) > 0 {
			r.hold("新批次有覆盖或依据提示，请逐条核对复核报告。")
		}
		if len(hits(f, r.After)) > 1 {
			r.hold("新批次内有多条相同业务路径，无法唯一对应。")
		}
	}
	if q := r.Quality; q != nil {
		if q.MissingLoad {
			r.hold("有工单缺少可用附件数或跨档，请复核事件表。")
		}
		if q.MissingShift {
			r.hold("有工单缺少可用班次或涉及多个班次，请复核事件表。")
		}
	}
}

// Compare the old bytes against a rendering of the candidate at the old
// variant, not against labels or truncated scenario identifiers.
func matched(a, b Flow, prior, normalized batch) Match {
	m := Match{From: a.Index, To: b.Index, Verdict: "same", Changes: []string{}}
	diff := func(on bool, msg string) {
		if on {
			m.Changes = append(m.Changes, msg)
		}
	}
	diff(a.Index != b.Index, "批内序号变动，旧序号不能直接沿用。")
	diff(a.Basis != b.Basis, "行业判断的依据变动。")
	diff(a.Load != b.Load, "附件档或档位依据变动。")
	diff(a.Shifts != b.Shifts, "交接班次变动。")
	diff(a.MaxPending != b.MaxPending || a.PerCheck != b.PerCheck, "清点上限或每次核对份数变动。")
	diff(!slices.Equal(a.Notes, b.Notes), "复核提示变动。")
	s1, r1 := prior.pair(a.Index)
	s2, r2 := normalized.pair(b.Index)
	diff(!bytes.Equal(s1, s2), "相同变体下，场景内容有变化。")
	diff(!bytes.Equal(r1, r2), "相同变体下，复核报告有变化。")
	if len(m.Changes) > 0 {
		m.Verdict = "changed"
	} else if a.Variant != b.Variant {
		m.Verdict = "variant"
		m.Changes = append(m.Changes, "仅更换合成变体，还原旧变体后两份文件均一致。")
	}
	return m
}

func (r *Report) compare(prior, normalized batch) {
	if len(r.Before) == 0 {
		for _, f := range r.After {
			r.Matches = append(r.Matches, Match{0, f.Index, "initial", []string{}})
		}
		return
	}
	if r.Before[0].Industry != r.After[0].Industry {
		r.hold("新旧批次的行业不同，请检查来源与业务范围。")
	}
	if len(r.Before) != len(r.After) {
		r.hold("流程数量发生变化，不能直接沿用旧批序号。")
	}
	for _, old := range r.Before {
		match := hits(old, r.After)
		if len(match) == 0 {
			r.Matches = append(r.Matches, Match{old.Index, 0, "missing", []string{"本批未找到行业、设备和环节顺序均相同的流程。"}})
			r.hold("有旧流程未找到对应项。请确认是采样范围变化还是业务变化。")
			continue
		}
		if len(match) > 1 || len(hits(old, r.Before)) != 1 {
			r.Matches = append(r.Matches, Match{old.Index, 0, "ambiguous", []string{"同一业务路径存在多个候选，无法自动配对。"}})
			r.hold("流程无法一一对应，请检查分组。")
			continue
		}
		m := matched(old, r.After[match[0]-1], prior, normalized)
		if m.Verdict == "changed" {
			r.hold("已对应的流程存在变动，请核对序号、规则与复核依据。")
		}
		r.Matches = append(r.Matches, m)
	}
	for _, f := range r.After {
		h := hits(f, r.Before)
		if len(h) == 1 && len(hits(f, r.After)) == 1 {
			continue
		}
		if len(h) == 0 {
			r.Matches = append(r.Matches, Match{0, f.Index, "added", []string{"旧批次中没有可唯一沿用的相同业务流程。"}})
			r.hold("有新流程未取得对应的旧批次依据。")
		} else {
			r.Matches = append(r.Matches, Match{0, f.Index, "ambiguous", []string{"同一业务路径无法唯一对应。"}})
			r.hold("流程无法一一对应，请检查分组。")
		}
	}
}

// Run infers one local batch. Nil previous explicitly selects first-time
// preparation. An empty, damaged or unexpected baseline never does so.
// A held comparison returns a diagnostic report and no exportable bytes.
func Run(raw []byte, previous renewio.Files, opt Options) (Report, renewio.Files, error) {
	var old batch
	var e error
	if opt.Variant < 0 || opt.Variant > 9999 || (opt.Mapping != nil || opt.Sensitivity || opt.Minimize) && !opt.Events {
		return Report{}, nil, adapt.ErrOption
	}
	if previous != nil {
		old, e = inspect(previous, true)
		if e != nil {
			return Report{}, nil, e
		}
	}
	if opt.Expect != "" && opt.Expect != old.digest {
		return Report{}, nil, ErrAnchor
	}
	if opt.Variant == 0 {
		opt.Variant = max(old.variant, 1)
	}
	out := Report{Schema: "ouroboros-renew-v1", Status: "initial", Source: "adapter",
		Reasons: []string{}, Before: append([]Flow{}, old.flows...), BaselineSHA: old.digest}
	var items []adapt.Template
	var history *intake.History
	if opt.Events {
		out.Source = "events"
		var q intake.Quality
		history, out.Minimization, e = intake.Prepare(raw, opt.Mapping, opt.Minimize)
		if e != nil {
			return Report{}, nil, e
		}
		items, q, e = history.Analyze()
		out.Quality = &q
	} else {
		items, e = adapt.AnalyzeAll(raw, "auto")
	}
	if e != nil {
		return Report{}, nil, e
	}
	candidate, e := render(items, opt.Variant)
	if e != nil {
		return Report{}, nil, e
	}
	out.After = candidate.flows
	out.CandidateSHA = candidate.digest
	normal := candidate
	if previous != nil {
		out.Status = "same"
		if old.variant != candidate.variant {
			out.Status = "variant"
			normal, e = render(items, old.variant)
			if e != nil {
				return Report{}, nil, e
			}
		}
	}
	out.evidence()
	out.compare(old, normal)
	// Also check the entire file set, including the multi-flow index.
	if previous != nil && out.Status != "review" && old.digest != normal.digest {
		out.hold("同一变体的合成批次内容不一致，请重新核对全部文件。")
	}
	if opt.Sensitivity {
		if e = out.checkSensitivity(history, opt.Variant, items, candidate); e != nil {
			return Report{}, nil, e
		}
	}
	if out.Status == "review" {
		return out, nil, nil
	}
	out.Exportable = true
	return out, candidate.files, nil
}
