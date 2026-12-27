package main

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
)

// Impacts are properties of the complete remaining table. Risks below
// describe a further one-order omission from that table.
type impact uint8

const (
	intact impact = 0
	shift  impact = 1
	route  impact = 2
)

func (k impact) String() string {
	return [...]string{"same", "shifts", "paths+evidence", "paths+shifts+evidence"}[k]
}

// Our manual policy only applies to these three groups. A branch or shift
// needs three independent supporting orders to retain its contribution.
func (m mask) present() impact {
	var e impact
	if perGroup-m.losses(0) < 3 || perGroup-m.losses(1) < 3 {
		e |= shift
	}
	if perGroup-m.losses(2) < 3 {
		e |= route
	}
	return e
}

func (m mask) next() (string, impact) {
	if m.present() != intact {
		return "deferred", 0
	}
	var risk impact
	for i := 0; i < orders; i++ {
		if !m.has(i) {
			risk |= (m | 1<<i).present()
		}
	}
	if risk != intact {
		return "changed", risk
	}
	return "stable", 0
}

type flow struct {
	Index                    int
	Industry, Shifts, Load   string
	Basis, Assets, Process   string
	Variant                  int
	Max                      int `json:"max_pending"`
	Rate                     int `json:"per_check"`
	Equipment, Stages, Notes []string
	Scene                    string `json:"scenario_sha256"`
	Review                   string `json:"review_sha256"`
}
type match struct {
	From, To int
	Verdict  string
	Changes  []string
}
type facts struct {
	Schema, Source string
	Before, After  []flow
	Matches        []match
	Quality        json.RawMessage
	Candidate      string `json:"candidate_sha256"`
	Baseline       string `json:"baseline_sha256"`
}
type report struct {
	facts
	Status      string
	Exportable  *bool
	Reasons     []string
	Sensitivity json.RawMessage
}
type result struct {
	report
	public, zip []byte
	state       string
	risk        impact
}

func checkSensitivity(raw json.RawMessage) (string, impact, error) {
	var v map[string]json.RawMessage
	var state string
	bad := errors.New("unexpected sensitivity annotation")
	if json.Unmarshal(raw, &v) != nil || len(v) != 7 || json.Unmarshal(v["state"], &state) != nil {
		return "", 0, bad
	}
	var risk impact
	for name, flag := range map[string]impact{"shifts": shift, "paths": route, "evidence": route, "order": 0, "load": 0, "insufficient": 0} {
		switch string(v[name]) {
		case "false":
		case "true":
			if flag == 0 {
				return "", 0, bad
			}
			risk |= flag
		default:
			return "", 0, bad
		}
	}
	if string(v["paths"]) != string(v["evidence"]) {
		return "", 0, bad
	}
	return state, risk, nil
}

const (
	deltaReason = "已对应的流程存在变动，请核对序号、规则与复核依据。"
	missingNote = "部分工单未形成有充分支持的完整顺序，未纳入本场景。"
)

func reasons(now, risk impact) []string {
	switch now {
	case shift:
		return []string{deltaReason}
	case route:
		return []string{
			"新批次有覆盖或依据提示，请逐条核对复核报告。",
			"流程数量发生变化，不能直接沿用旧批序号。",
			deltaReason,
			"有旧流程未找到对应项。请确认是采样范围变化还是业务变化。",
		}
	}
	out := []string{}
	if risk&route != 0 {
		out = append(out, "少一张工单可能改变设备或流程覆盖。请核对不同业务线的样本。")
	}
	if risk&shift != 0 {
		out = append(out, "少一张工单可能改变交接班次。请核对各班次的覆盖范围。")
	}
	if risk&route != 0 {
		out = append(out, "少一张工单可能改变复核依据或合成文件。请核对样本完整性。")
	}
	return out
}

// Classify the observed candidate independently of the removal labels.
// A missing transport line also changes the surviving drainage review.
func compare(base, now result) (impact, error) {
	bad := errors.New("unexpected business change or matching reason")
	if !reflect.DeepEqual(now.Before, base.After) || now.Baseline != base.Candidate || len(now.Matches) != 2 {
		return 0, bad
	}
	if len(now.After) == 0 || len(now.After) > 2 {
		return 0, bad
	}
	stable := []match{{1, 1, "same", []string{}}, {2, 2, "same", []string{}}}
	if now.Candidate == base.Candidate {
		if !reflect.DeepEqual(now.After, base.After) || !reflect.DeepEqual(stable, now.Matches) {
			return 0, bad
		}
		return intact, nil
	}
	a, b := base.After[0], now.After[0]
	if a.Review == b.Review || len(b.Review) != 64 {
		return 0, bad
	}
	a.Review = b.Review
	if len(now.After) == 1 {
		stable[0] = match{1, 1, "changed", []string{"复核提示变动。", "相同变体下，复核报告有变化。"}}
		stable[1] = match{2, 0, "missing", []string{"本批未找到行业、设备和环节顺序均相同的流程。"}}
		a.Notes = []string{missingNote}
		if !reflect.DeepEqual(a, b) || !reflect.DeepEqual(stable, now.Matches) {
			return 0, bad
		}
		return route, nil
	}
	stable[0] = match{1, 1, "changed", []string{"交接班次变动。", "相同变体下，场景内容有变化。", "相同变体下，复核报告有变化。"}}
	if a.Scene == b.Scene || len(b.Scene) != 64 {
		return 0, bad
	}
	a.Shifts, a.Scene = "通用交接", b.Scene
	if !reflect.DeepEqual(a, b) || !reflect.DeepEqual(now.After[1], base.After[1]) || !reflect.DeepEqual(stable, now.Matches) {
		return 0, bad
	}
	return shift, nil
}

func (r result) validate(base result, m mask, checked bool) (impact, error) {
	now, err := compare(base, r)
	if err != nil {
		return 0, err
	}
	if now != m.present() {
		return 0, errors.New("changed candidate differs from manual label")
	}
	var state string
	var risk impact
	if checked {
		state, risk = m.next()
	}
	if r.state != state || r.risk != risk || !reflect.DeepEqual(r.Reasons, reasons(now, risk)) {
		return 0, errors.New("unexpected warning state, flags or reasons")
	}
	if now == intact && risk == intact {
		if r.Status != "same" || !slices.Equal(r.zip, base.zip) {
			return 0, errors.New("expected unchanged ZIP")
		}
	} else if r.Status != "review" || r.zip != nil {
		return 0, errors.New("expected review without ZIP")
	}
	return now, nil
}

func (r result) initial() error {
	bad := errors.New("unexpected full twelve-order reference")
	if r.Candidate != "ab5d64365fe6f64171f68827257ac7caa035bfa4ea71a6c7d27a56f61098bd59" || r.Status != "initial" || r.Baseline != "" || len(r.Before) != 0 || len(r.After) != 2 || len(r.Reasons) != 0 {
		return bad
	}
	for i, c := range []int{0, 2} {
		v, class := r.After[i], classes[c]
		if v.Index != i+1 || v.Variant != 1 || v.Industry != "矿业" || strings.Join(v.Equipment, "+") != class.asset || !slices.Equal(v.Stages, class.steps) || v.Load != []string{"较多附件", "少量附件"}[i] || v.Shifts != []string{"两班交接", "通用交接"}[i] || len(v.Notes) > 0 {
			return bad
		}
	}
	return nil
}
