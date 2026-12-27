package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

type result struct {
	kind, notice, hash string
}

type manifest struct {
	Schema  string
	Variant int
	Flows   []flow
}

type flow struct {
	Index            int
	Equipment, Steps []string
	ID               string `json:"scenario_id"`
}

type review struct {
	Schema, Code, Industry, Process, Assets, Load string
	Variant                                       int
	ID                                            string   `json:"scenario_id"`
	Notes                                         []string `json:"review_notes"`
}

type profile struct {
	Version   string
	Lines     []string
	Stages    []struct{ Title string }
	Inventory struct {
		Max int `json:"max_pending"`
		Per int `json:"per_check"`
	}
}

const (
	logisticLines = "仓配周转箱|收发托盘"
	pumpLines     = "排水泵组 · 甲组|排水泵组 · 乙组"
	truckLines    = "矿用运输车 · 甲组|矿用运输车 · 乙组"
	inspection    = "班次交接|设备巡检|交接归档"
)

// Literal public vocabulary, independent of how the adapter arrives at
// a classification. The profile body, review and manifest must agree.
type shape struct {
	code, industry, lines, steps, name string
	generic, basic                     bool
}

var allowed = []shape{
	{"logistics", "仓储物流", logisticLines, "收货登记|上架核对|拣配复核|发运交接", baseLog, true, true},
	{"logistics", "仓储物流", logisticLines, "收货登记|拣配复核|发运交接", orderLog, true, false},
	{"medical", "医疗设备后勤", "后勤转运设备|院内设备柜", "到库登记|科室领用|归还复查|资产归档", baseMed, true, true},
	{"mining", "矿业", "采区巡检设备|矿区作业设备", "班次交接|设备巡检|检修复查|交接归档", baseMine, true, true},
	{"mining", "矿业", pumpLines, "班次交接|排水复核|交接归档", "泵排水", false, false},
	{"mining", "矿业", pumpLines, inspection, "泵巡检", false, false},
	{"mining", "矿业", truckLines, inspection, "矿卡巡检", false, false},
}

func assess(r review, p profile, f *flow) (string, string, error) {
	stages := make([]string, len(p.Stages))
	for i, x := range p.Stages {
		stages[i] = x.Title
	}
	for _, a := range allowed {
		if !slices.Equal(p.Lines, strings.Split(a.lines, "|")) || !slices.Equal(stages, strings.Split(a.steps, "|")) {
			continue
		}
		if p.Version != "fit-"+a.code+"-v1" || r.Code != a.code || r.Industry != a.industry {
			return "", "", errors.New("profile and review disagree on sector")
		}
		if f != nil {
			object, _, _ := strings.Cut(p.Lines[0], " · ")
			if f.ID != r.ID || !slices.Equal(stages, f.Steps) || !slices.Equal(f.Equipment, []string{object}) {
				return "", "", errors.New("manifest and scoped profile disagree")
			}
		}
		notes := strings.Join(r.Notes, "\n")
		assets, process := "至少三张不同工单支持的类别", "多张工单一致的环节顺序"
		if a.generic {
			assets = "行业通用对象"
		}
		if a.basic {
			process = "行业基础流程"
		}
		if r.Assets != assets || r.Process != process || strings.Contains(notes, "采用行业通用对象") != a.generic ||
			strings.Contains(notes, "采用行业基础流程") != a.basic {
			return "", "", errors.New("unexpected review evidence or fallback notice")
		}
		var warnings []string
		if strings.Contains(notes, "部分工单的设备未能归入所示类别") {
			warnings = append(warnings, partial)
		}
		if strings.Contains(notes, "存在无法关联到工单的记录") {
			warnings = append(warnings, missing)
		}
		tag := ""
		switch {
		case r.Load == "标准档" && p.Inventory.Max == 8 && p.Inventory.Per == 2:
			tag = "标准"
		case r.Load == "少量附件" && p.Inventory.Max == 4 && p.Inventory.Per == 1:
			tag = "少量"
		case r.Load == "较多附件" && p.Inventory.Max == 12 && p.Inventory.Per == 2:
			tag = "较多"
		default:
			return "", "", errors.New("profile and review disagree on load")
		}
		if a.generic && tag == "标准" {
			tag = ""
		}
		return a.name + tag, strings.Join(warnings, "+"), nil
	}
	return "", "", errors.New("unrecognized route or equipment")
}

func inspectResult(preview, body []byte, f *flow) (result, error) {
	var r review
	var p profile
	hash := digest(body)
	if json.Unmarshal(preview, &r) != nil || r.Schema != "ouroboros-adapt-v1" || r.Variant != 1 || r.ID != hash[:16] || json.Unmarshal(body, &p) != nil {
		return result{}, errors.New("review or scenario invalid, or fingerprint disagrees")
	}
	name, note, e := assess(r, p, f)
	return result{name, note, hash}, e
}
