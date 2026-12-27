package renew

import (
	"slices"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/intake"
)

// Sensitivity summarizes an entire local check. It never describes the
// removed order, how many alternatives exist, or a candidate for any subset.
type Sensitivity struct {
	State        string `json:"state"`
	Paths        bool   `json:"paths"`
	Shifts       bool   `json:"shifts"`
	Load         bool   `json:"load"`
	Order        bool   `json:"order"`
	Evidence     bool   `json:"evidence"`
	Insufficient bool   `json:"insufficient"`
}

func (s Sensitivity) Summary() string {
	switch s.State {
	case "stable":
		return "逐一少一张完整工单，合成文件均不变。仍需核对采样范围。"
	case "changed":
		return "少一张完整工单就可能改变结果。"
	case "limited":
		return "超出本地检查上限，未作抽样推断。"
	default:
		return "本批已有待复核事项，暂未检查。"
	}
}

// difference compares a synthetic alternative against the full new batch
// at exactly the same variant. An unrecognized byte change is also a hold.
func difference(full, subset batch) Sensitivity {
	var d Sensitivity
	if full.digest == subset.digest {
		return d
	}
	d.Paths = len(full.flows) != len(subset.flows)
	for _, f := range subset.flows {
		if f.Process != supported || f.Assets == generic {
			d.Insufficient = true
			d.Evidence = true
		}
		if len(f.Notes) > 0 {
			d.Evidence = true
		}
		indexes := hits(f, full.flows)
		if len(indexes) != 1 || len(hits(f, subset.flows)) != 1 {
			d.Paths = true
			continue
		}
		a := full.flows[indexes[0]-1]
		d.Order = d.Order || a.Index != f.Index
		d.Shifts = d.Shifts || a.Shifts != f.Shifts
		d.Load = d.Load || a.Load != f.Load || a.MaxPending != f.MaxPending || a.PerCheck != f.PerCheck
		d.Evidence = d.Evidence || a.Basis != f.Basis || a.Assets != f.Assets || !slices.Equal(a.Notes, f.Notes)
	}
	if d == (Sensitivity{}) {
		d.Evidence = true
	}
	return d
}

func (r *Report) checkSensitivity(raw []byte, opt Options, items []adapt.Template, full batch) error {
	if r.Status == "review" {
		r.Sensitivity = &Sensitivity{State: "deferred"}
		return nil
	}
	var s Sensitivity
	complete, err := intake.CheckRemovals(raw, opt.Mapping, func(subset []adapt.Template, e error) error {
		switch e {
		case adapt.ErrWeak, adapt.ErrFragmented, adapt.ErrConflict:
			s.Insufficient = true
			return nil
		case nil:
		default:
			return e
		}
		// Rendering the same ordered finite templates at the same variant
		// is deterministic, including the index and review files.
		if slices.Equal(items, subset) {
			return nil
		}
		alternative, err := render(subset, opt.Variant)
		if err != nil {
			return err
		}
		d := difference(full, alternative)
		s.Paths = s.Paths || d.Paths
		s.Shifts = s.Shifts || d.Shifts
		s.Load = s.Load || d.Load
		s.Order = s.Order || d.Order
		s.Evidence = s.Evidence || d.Evidence
		s.Insufficient = s.Insufficient || d.Insufficient
		return nil
	})
	if err != nil {
		return err
	}
	r.Sensitivity = &s
	if !complete {
		s.State = "limited"
		r.hold("规范化后的工单结构超过本地检查范围。请按独立业务范围复核，勿删单凑数。")
		return nil
	}
	if s == (Sensitivity{}) {
		s.State = "stable"
		return nil
	}
	s.State = "changed"
	// Always present causes in the same order. Do not let map iteration
	// order or the first subset to change influence what the reviewer sees.
	if s.Paths {
		r.hold("少一张工单可能改变设备或流程覆盖。请核对不同业务线的样本。")
	}
	if s.Shifts {
		r.hold("少一张工单可能改变交接班次。请核对各班次的覆盖范围。")
	}
	if s.Load {
		r.hold("少一张工单可能改变附件档或清点规则。请核对各类附件的分布。")
	}
	if s.Order {
		r.hold("少一张工单可能改变流程的批内序号。请核对流程对应关系。")
	}
	if s.Evidence {
		r.hold("少一张工单可能改变复核依据或合成文件。请核对样本完整性。")
	}
	if s.Insufficient {
		r.hold("少一张工单可能使支持不足。请补充同一范围内的独立闭单记录。")
	}
	return nil
}
