// Package change compares two in-memory batches derived from the catalog.
// It has no file parser. Only locally generated choices and categorical
// review fields are retained, never a source row or a snapshot of a visit.
package change

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
)

type Shape struct {
	Industry, Object, Route, Load, Shifts, ID string
	Variant                                   int
	basis, assets, process, notes             string
}

type Difference struct {
	Previous, Current int // 1-based in the respective batch; zero means absent
	Status, Object    string
	Details           []string
}

func Capture(batch adapt.Collection) ([]Shape, error) {
	if len(batch.Flows) < 1 || len(batch.Flows) > adapt.MaxFlows || len(batch.Reviews) != len(batch.Flows) {
		return nil, adapt.ErrInternal
	}
	var out []Shape
	for i, f := range batch.Flows {
		var r adapt.Report
		if json.Unmarshal(batch.Reviews[i], &r) != nil || r.Scenario == "" || r.Scenario != f.Profile || r.Variant < 1 || f.Index != i+1 || len(f.Equipment) == 0 || len(f.Steps) < 3 {
			return nil, adapt.ErrInternal
		}
		out = append(out, Shape{Industry: r.Industry, Object: strings.Join(f.Equipment, "、"), Route: strings.Join(f.Steps, " → "), Load: r.Load, Shifts: r.Shifts, ID: r.Scenario, Variant: r.Variant,
			basis: r.Basis, assets: r.Assets, process: r.Process, notes: strings.Join(r.ReviewNotes, " ")})
	}
	return out, nil
}

func difference(from, to Shape) Difference {
	x := Difference{Status: "规则一致", Object: to.Object}
	for _, f := range [][3]string{
		{"对象", from.Object, to.Object},
		{"环节", from.Route, to.Route},
		{"附件", from.Load, to.Load},
		{"班次", from.Shifts, to.Shifts},
	} {
		if f[1] != f[2] {
			x.Status = "业务规则变动"
			x.Details = append(x.Details, fmt.Sprintf("%s　%s → %s", f[0], f[1], f[2]))
		}
	}
	if from.basis != to.basis || from.process != to.process || from.assets != to.assets || from.notes != to.notes {
		if len(x.Details) == 0 {
			x.Status = "复核依据变动"
		}
		x.Details = append(x.Details, "复核依据或覆盖提示有变化，请比对两次复核报告。")
	}
	if from.Variant != to.Variant {
		if len(x.Details) == 0 {
			x.Status = "仅更换合成批次"
		}
		x.Details = append(x.Details, fmt.Sprintf("变体 %d → %d", from.Variant, to.Variant))
	} else if from.ID != to.ID && len(x.Details) == 0 {
		x.Status = "场景文件变动"
	}
	if len(x.Details) == 0 {
		x.Details = []string{"本次与对照批次的合成规则和变体相同。"}
	}
	return x
}

// Prefer an exact object and route. A partial match is only a suggestion:
// it must be mutually unique in the *original* batches, not just among
// leftovers. A generic fallback does not establish business continuity.
func Compare(previous, current []Shape) []Difference {
	if len(previous) == 0 || len(current) == 0 {
		return nil
	}
	eq := func(a, b Shape) bool { return a.Industry == b.Industry && a.Object == b.Object && a.Route == b.Route }
	cue := func(a, b Shape) bool {
		if a.Industry != b.Industry {
			return false
		}
		sameObject := a.Object == b.Object && a.assets != "行业通用对象" && b.assets != "行业通用对象"
		sameRoute := a.Route == b.Route && a.process != "行业基础流程" && b.process != "行业基础流程"
		return sameObject || sameRoute
	}
	candidates := func(source Shape, pool []Shape, test func(Shape, Shape) bool) []int {
		var hits []int
		for i, x := range pool {
			if test(source, x) {
				hits = append(hits, i)
			}
		}
		return hits
	}
	matched := make([]int, len(current))
	var used []int
	for _, match := range []func(Shape, Shape) bool{eq, cue} {
		for i, item := range current {
			if matched[i] != 0 {
				continue
			}
			hits := candidates(item, previous, match)
			if len(hits) != 1 {
				continue
			}
			j := hits[0]
			if slices.Contains(used, j) || len(candidates(previous[j], current, match)) != 1 {
				continue
			}
			matched[i] = j + 1
			used = append(used, j)
		}
	}
	var out []Difference
	for i, item := range current {
		n := matched[i]
		if n != 0 {
			x := difference(previous[n-1], item)
			x.Previous, x.Current = n, i+1
			out = append(out, x)
		} else {
			status := "本批新增"
			if len(candidates(item, previous, cue)) > 0 {
				status = "对应关系待核"
			}
			out = append(out, Difference{Current: i + 1, Status: status, Object: item.Object, Details: []string{item.Industry + " · " + item.Route}})
		}
	}
	for j, item := range previous {
		if slices.Contains(used, j) {
			continue
		}
		status := "本批未见"
		if len(candidates(item, current, cue)) > 0 {
			status = "未唯一匹配"
		}
		out = append(out, Difference{Previous: j + 1, Status: status, Object: item.Object, Details: []string{item.Industry + " · " + item.Route}})
	}
	return out
}
