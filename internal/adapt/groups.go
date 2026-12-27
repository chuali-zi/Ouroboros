package adapt

import (
	"bytes"
	"errors"
	"sort"
)

const MaxFlows = 8

var (
	ErrMultiple   = errors.New("识别到多条独立流程。请先用 -preview 查看清单，再用 -scope 选择序号，或用 -out 新目录导出全部")
	ErrScope      = errors.New("没有这个流程序号，请先查看复核清单")
	ErrConflict   = errors.New("同一条流程内的设备与专用环节不相符，请按实际业务复核后再导入")
	ErrFragmented = errors.New("完整流程的支持不足或分支过多，已停止组合。请按业务线缩小范围。同一路线出现不同附件档时，请确认每张工单只关联一类设备且各类证据充分")
)

// A choice is public, catalog-backed metadata. It never names a department
// or reports how many original observations supported a particular path.
type Choice struct {
	Index     int      `json:"index"`
	Steps     []string `json:"steps"`
	Equipment []string `json:"equipment"`
}

func (t Template) Choice(index int) Choice {
	p := t.values
	c := Choice{Index: index}
	if p.Sector == 0 || int(p.Sector) > len(library) {
		return c
	}
	d := library[p.Sector-1]
	if p.Stages == (route{}) {
		copy(p.Stages[:], d.standard)
	}
	for _, v := range p.Stages {
		if v == 0 {
			break
		}
		c.Steps = append(c.Steps, d.steps[v-1].label)
	}
	for i, a := range d.assets {
		if p.Assets&(1<<i) != 0 {
			c.Equipment = append(c.Equipment, a.label)
		}
	}
	if len(c.Equipment) == 0 {
		c.Equipment = append(c.Equipment, d.defaults[:]...)
	}
	return c
}

// A dedicated step must not be paired with an unrelated equipment family.
// Generic steps have no constraint. This is an explicit catalog check, not
// an inference of engineering compatibility beyond the curated examples.
func (a *analysis) compatible(p pattern) bool {
	d := library[p.Sector-1]
	if d.code != "mining" {
		return true
	}
	// Check the intersection even when no equipment crossed the privacy
	// threshold. Never infer an actual equipment class from this check.
	allowed := uint16(1<<len(d.assets) - 1)
	for _, id := range p.Stages {
		if id == 0 {
			break
		}
		choices, specific := mineEquipment[d.steps[id-1].label]
		if !specific {
			continue
		}
		for j, asset := range d.assets {
			if !choices[asset.label] {
				allowed &^= 1 << j
			}
		}
	}
	if allowed == 0 {
		return false
	}
	// Use all recognized categories to reject a contradiction, even when
	// a category is too rare to be disclosed in a generated scenario.
	for _, o := range a.cases {
		if o.types[p.Sector-1]&^allowed != 0 {
			return false
		}
	}
	return true
}

var mineEquipment = map[string]map[string]bool{
	"排水复核": {"排水泵组": true},
	"通风复核": {"通风机组": true},
	"采装复核": {"采装设备": true, "矿用运输车": true},
	"运输交接": {"矿用运输车": true, "矿石输送线": true, "采装设备": true},
}

// Split by supported, ordered paths BEFORE selecting equipment, shift and
// attachment categories. Minority observations cannot leak into another
// path's profile. The main path is never silently chosen among several.
func (a *analysis) groups(p pattern, evidence support) ([]Template, error) {
	d := int(p.Sector - 1)
	var trusted []route
	covered := evidence.covered
	for r, n := range evidence.byPath {
		if n >= MinCases {
			trusted = append(trusted, r)
		}
	}
	if len(trusted) > MaxFlows || len(trusted) > 1 && covered*3 < 2*len(a.cases) {
		return nil, ErrFragmented
	}
	if len(trusted) == 0 || covered*3 < 2*len(a.cases) {
		// No reliable detailed procedure. Generic templates contain no
		// pump-, ventilation- or transport-specific checks.
		p.Stages = route{}
		return []Template{{values: p}}, nil
	}
	sort.Slice(trusted, func(i, j int) bool { return bytes.Compare(trusted[i][:], trusted[j][:]) < 0 })
	parts := make(map[route]*analysis, len(trusted))
	for _, r := range trusted {
		parts[r] = &analysis{cases: make(map[[32]byte]*observation), columns: a.columns, rows: a.rows}
	}
	for id, o := range a.cases {
		if g := parts[o.paths[d]]; g != nil {
			g.cases[id] = o
		}
	}
	out := make([]Template, 0, len(trusted))
	for _, r := range trusted {
		local := parts[r].summarize(d)
		local.Basis = p.Basis
		local.Unlinked = p.Unlinked
		local.Omitted = covered < len(a.cases)
		local.Stages = r
		if !parts[r].compatible(local) {
			return nil, ErrConflict
		}
		children, err := parts[r].splitEquipment(local)
		if err != nil {
			return nil, err
		}
		if len(children) == 0 {
			out = append(out, Template{values: local})
		} else {
			for _, child := range children {
				out = append(out, Template{values: child})
			}
		}
		if len(out) > MaxFlows {
			return nil, ErrFragmented
		}
	}
	for i := range out {
		out[i].values.Partitioned = len(out) > 1
	}
	return out, nil
}
