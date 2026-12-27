// Package reviewpair checks whether a complete synthetic workflow and its
// report can be reproduced with the current adapter. It does not establish
// the source of the inputs, a human review or permission to distribute them.
package reviewpair

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/rotation"
)

// ErrPair never includes a parser diagnostic, a field name or input text.
var ErrPair = errors.New("请提供匹配的完整合成流程与复核报告")

const (
	maxBytes      = 32 << 10
	fullPath      = "多张工单一致的环节顺序"
	genericAssets = "行业通用对象"
)

// Validate accepts only canonical output bytes, including the trailing LF.
// A supported sequence may happen to equal an industry's default sequence.
// Reject fallback reports even when the scene alone cannot distinguish them.
func Validate(scenario, review []byte) error {
	if len(scenario) == 0 || len(scenario) > maxBytes || len(review) == 0 || len(review) > maxBytes {
		return ErrPair
	}
	var given adapt.Report
	if json.Unmarshal(review, &given) != nil || given.Process != fullPath || given.Variant < 1 || given.Variant > 9999 {
		return ErrPair
	}
	// Bound all repeated strings and list sizes before constructing rows.
	rules, err := rotation.Compile(scenario)
	if err != nil {
		return ErrPair
	}
	plan := rules.Plan()
	if plan.Profile != given.Scenario {
		return ErrPair
	}
	table, err := sample(plan, given)
	if err != nil {
		return ErrPair
	}
	flows, err := adapt.AnalyzeAll(table, "auto")
	if err != nil || len(flows) != 1 {
		return ErrPair
	}
	fresh, err := flows[0].Render(given.Variant)
	if err != nil || !bytes.Equal(scenario, fresh.Scenario) || !sourceChoices(&fresh.Report, given) {
		return ErrPair
	}
	// This byte comparison also excludes extra, duplicate or reordered keys,
	// alternate JSON spellings and any unrecognized notes or free text.
	canonical, err := fresh.Review()
	if err != nil || !bytes.Equal(review, canonical) {
		return ErrPair
	}
	return nil
}

// sample synthesizes evidence for one route only. Use the exact adapter
// vocabulary for each proposed step and equipment class. The regenerated
// scene must match even the parts not used here (notes, stations, IDs, etc.).
func sample(plan rotation.Plan, r adapt.Report) ([]byte, error) {
	switch r.Code {
	case "mining", "logistics", "manufacturing", "medical":
	default:
		return nil, ErrPair
	}
	var amount string
	switch r.Load {
	case "标准档": // An absent count and a regular count have identical inventory limits.
	case "少量附件":
		amount = "1"
	case "常规附件":
		amount = "8"
	case "较多附件":
		amount = "13"
	default:
		return nil, ErrPair
	}
	var shifts []string
	switch r.Shifts {
	case "通用交接":
		shifts = []string{""}
	case "两班交接":
		shifts = []string{"早班", "夜班"}
	case "三班交接":
		shifts = []string{"早班", "中班", "夜班"}
	default:
		return nil, ErrPair
	}

	var objects []string
	if r.Assets == genericAssets {
		objects = []string{""}
	} else {
		// Compile has already checked that the number of lines is even.
		for i := 0; i < len(plan.Lines); i += 2 {
			name, ok := strings.CutSuffix(plan.Lines[i], " · 甲组")
			if !ok || name == "" || plan.Lines[i+1] != name+" · 乙组" {
				return nil, ErrPair
			}
			objects = append(objects, name)
		}
	}

	var b bytes.Buffer
	w := csv.NewWriter(&b)
	if err := w.Write([]string{"行业", "工单号", "设备类型", "环节", "环节序号", "附件数", "班次"}); err != nil {
		return nil, ErrPair
	}
	id := 0
	for _, obj := range objects {
		for _, shift := range shifts {
			for n := 0; n < adapt.MinCases; n++ {
				id++
				for i, stage := range plan.Stages {
					row := []string{r.Code, strconv.Itoa(id), obj, stage.Title, strconv.Itoa(i + 1), amount, shift}
					if err := w.Write(row); err != nil {
						return nil, ErrPair
					}
				}
			}
		}
	}
	w.Flush()
	if w.Error() != nil {
		return nil, ErrPair
	}
	return b.Bytes(), nil
}

// Only source-dependent facts can differ from the replay. They are finite
// choices and cannot be authenticated without the original import. Preserve
// the renderer's mandatory summary and any generic-object warning verbatim.
func sourceChoices(expected *adapt.Report, given adapt.Report) bool {
	switch given.Basis {
	case "行业列明确指定", "两个以上独立行业字段类别", "行业线索与重复业务类别相符", "使用者确认行业":
		expected.Basis = given.Basis
	default:
		return false
	}
	const grouped = "已分开生成多条业务流程。本场景的对象、班次与附件档只由同组工单决定。"
	if len(given.Summary) > 0 && given.Summary[0] == grouped {
		expected.Summary = append([]string{grouped}, expected.Summary...)
	}

	const incomplete = "部分工单的设备未能归入所示类别，已单独核对所示类别的附件档与班次。请复核设备范围。"
	var notes []string
	for _, note := range []string{
		"存在无法关联到工单的记录，这些记录没有参与流程分组。",
		incomplete,
		"部分工单未形成有充分支持的完整顺序，未纳入本场景。",
	} {
		i := len(notes)
		if i < len(given.ReviewNotes) && given.ReviewNotes[i] == note {
			if note == incomplete && expected.Assets == genericAssets {
				return false
			}
			notes = append(notes, note)
		}
	}
	expected.ReviewNotes = append(notes, expected.ReviewNotes...)
	return true
}
