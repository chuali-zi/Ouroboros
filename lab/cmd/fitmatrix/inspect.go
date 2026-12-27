package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Only the public JSON contract is read. These hand labels tie each
// expected step to a role and two documents, independently of the CLI.
var station = map[string]string{
	"班次交接": "交班岗 交班清单 当班设备目录",
	"设备巡检": "巡检岗 设备巡检记录 当班点检表",
	"通风复核": "通风记录岗 通风巡检单 机组交接联",
	"排水复核": "泵房记录岗 泵房巡检单 排水值班记录",
	"采装复核": "采装记录岗 采装登记单 装车批次联",
	"运输交接": "运输记录岗 运输交接联 当班派车记录",
	"检修复查": "检修复核岗 检修工单 检修签认联",
	"交接归档": "矿区档案岗 班次归档目录 设备交接签注",
	"收货登记": "收货岗 到货清单 入库交接联",
	"上架核对": "上架岗 上架任务单 货位索引",
	"拣配复核": "拣配岗 拣配波次单 拣选记录",
	"装箱复核": "装箱岗 装箱清单 封箱签注",
	"发运交接": "发运岗 发运交接单 出库签收联",
	"生产领料": "备料岗 生产领料单 用料批次联",
	"首件确认": "首检岗 首件检验单 工序确认联",
	"工序巡检": "巡检岗 工序检查单 当班生产记录",
	"成品复核": "成品岗 成品检验单 完工清单",
	"完工交接": "交接岗 生产交接单 工单归档目录",
	"到库登记": "收件岗 设备登记单 资产接收联",
	"科室领用": "领用岗 科室领用单 设备移交联",
	"保养核对": "设备保养岗 保养交接单 维护签注",
	"归还复查": "归还岗 设备归还单 配件目录",
	"资产归档": "后勤档案岗 设备流转记录 资产归档联",
}

var sectors = map[string][2]string{
	"mining":        {"矿业", "矿区设备巡检台"},
	"logistics":     {"仓储物流", "仓储交接台"},
	"manufacturing": {"制造业", "生产工序复核台"},
	"medical":       {"医疗设备后勤", "院内设备交接台"},
}

type profile struct {
	Version, Title, Site string
	Lines                []string
	Stages               []struct {
		Title, Note string
		Checks      []string
	}
	Trail     struct{ Stations []string }
	Inventory struct {
		Max int `json:"max_pending"`
		Per int `json:"per_check"`
	}
	Followup struct {
		Rounds int
		Checks []struct{ Label, Note string }
	}
}

type review struct {
	Industry, Code, Basis, Assets, Process, Load, Shifts string
	Variant                                              int
	Summary                                              []string
	Notes                                                []string `json:"review_notes"`
	ID                                                   string   `json:"scenario_id"`
}

type indexEntry struct {
	Index            int
	Directory        string
	ID               string `json:"scenario_id"`
	Steps, Equipment []string
}

type observed struct {
	sector, refusal, digest string
	flows                   []flow
	profiles                []string
	issues                  []string
}

func (o *observed) issue(reason string) {
	if !slices.Contains(o.issues, reason) {
		o.issues = append(o.issues, reason)
	}
}

func (o *observed) readProfile(tc *trial, body, audit []byte, entry *indexEntry) {
	var p profile
	var v review
	if json.Unmarshal(body, &p) != nil || json.Unmarshal(audit, &v) != nil {
		o.issue("无法读取场景或复核报告")
		return
	}
	h := digest(body)
	o.profiles = append(o.profiles, h)
	if o.sector == "" {
		o.sector = v.Code
	}
	title, ok := sectors[v.Code]
	if !ok || v.Code != o.sector || v.Industry != title[0] || p.Title != title[1] || p.Version != "fit-"+v.Code+"-v1" {
		o.issue("行业标识冲突")
	}
	if v.ID != h[:16] || v.Variant != 1 || tc.refusal == "" && v.Basis != tc.method {
		o.issue("报告依据或指纹不符")
	}
	if !strings.HasSuffix(p.Site, " · "+v.Shifts) {
		o.issue("班次标签与场景不符")
	}
	limits := map[string][3]int{basic: {8, 2, 4}, small: {4, 1, 4}, normal: {8, 2, 4}, large: {12, 2, 6}}
	if lim, ok := limits[v.Load]; !ok || lim != [3]int{p.Inventory.Max, p.Inventory.Per, p.Followup.Rounds} {
		o.issue("附件档与循环规则不符")
	}
	var objects, steps []string
	f := flow{shift: v.Shifts, load: v.Load}
	switch v.Assets {
	case "行业通用对象":
		objects = p.Lines
		for _, x := range choices {
			if x.sector == v.Code && strings.Join(objects, " ") != x.fallback.objects {
				o.issue("通用对象误配")
			}
		}
	case "至少三张不同工单支持的类别":
		if len(p.Lines) == 0 || len(p.Lines)%2 != 0 {
			o.issue("对象分组不完整")
		}
		for i := 0; i+1 < len(p.Lines); i += 2 {
			label, ok := strings.CutSuffix(p.Lines[i], " · 甲组")
			if !ok || p.Lines[i+1] != label+" · 乙组" {
				o.issue("对象分组不符")
			}
			objects = append(objects, label)
		}
		f.objects = strings.Join(objects, " ")
	default:
		o.issue("未标明对象依据")
	}
	n := len(p.Stages)
	if n < 3 || len(p.Trail.Stations) != n || len(p.Followup.Checks) != n {
		o.issue("交接环节数量不符")
		return
	}
	previous := ""
	for i, x := range p.Stages {
		steps = append(steps, x.Title)
		items := strings.Fields(station[x.Title])
		if len(items) != 3 {
			o.issue("未识别的岗位")
			continue
		}
		who, doc, proof := items[0], items[1], items[2]
		recheck := p.Followup.Checks[i]
		if p.Trail.Stations[i] != who || !slices.Equal(x.Checks, []string{"核对" + doc, "复查" + proof}) ||
			!strings.Contains(x.Note, doc) || !strings.Contains(x.Note, proof) || !strings.Contains(x.Note, previous) ||
			recheck.Label != "复核"+doc || !strings.Contains(recheck.Note, proof) {
			o.issue("岗位、单据或交接依据不符")
		}
		previous = doc
	}
	if entry != nil && (entry.ID != v.ID || !slices.Equal(entry.Steps, steps) || !slices.Equal(entry.Equipment, objects)) {
		o.issue("索引与场景不一致")
	}
	switch v.Process {
	case "行业基础流程":
		for _, x := range choices {
			if x.sector == v.Code && strings.Join(steps, " ") != x.fallback.path {
				o.issue("基础流程误配")
			}
		}
	case "多张工单一致的环节顺序":
		f.path = strings.Join(steps, " ")
	default:
		o.issue("未标明流程依据")
	}
	notes := strings.Join(v.Notes, "")
	summary := strings.Join(v.Summary, "")
	shapeOnly := len(tc.source.rows) == 0
	noID := !shapeOnly && !slices.Contains(tc.source.fields, "工单号")
	if strings.Contains(notes, "行业基础流程") != (f.path == "") ||
		strings.Contains(notes, "行业通用对象") != (f.objects == "") ||
		strings.Contains(notes, "未纳入") != tc.omitted ||
		strings.Contains(notes, "无法关联") != tc.unlinked ||
		strings.Contains(summary, "仅使用字段名") != shapeOnly ||
		strings.Contains(summary, "没有可用的工单编号列") != noID ||
		strings.Contains(summary, "已分开") != (entry != nil) {
		o.issue("复核提示与证据不符")
	}
	o.flows = append(o.flows, f)
}

func (o *observed) inspect(tc *trial, files map[string][]byte) {
	data, grouped := files["index.json"]
	if !grouped {
		if len(files) != 2 {
			o.issue("单线产物数量不符")
		}
		o.readProfile(tc, files["scenario.json"], files["review.json"], nil)
	} else {
		var ix struct {
			Schema  string
			Variant int
			Flows   []indexEntry
		}
		if json.Unmarshal(data, &ix) != nil || ix.Schema != "ouroboros-flows-v1" || ix.Variant != 1 ||
			len(ix.Flows) < 2 || len(ix.Flows) > 8 || len(files) != 2*len(ix.Flows)+1 {
			o.issue("多分支索引或产物数量不符")
			return
		}
		for i, entry := range ix.Flows {
			d := fmt.Sprintf("flow-%02d", i+1)
			if entry.Index != i+1 || entry.Directory != d {
				o.issue("分组顺序与目录不符")
			}
			o.readProfile(tc, files[d+"/scenario.json"], files[d+"/review.json"], &entry)
		}
	}
	if tc.refusal != "" {
		o.issue("错误放行")
		return
	}
	if tc.sector != o.sector {
		o.issue("行业误配")
	}
	if len(o.flows) != len(tc.flows) {
		o.issue("分支数错误")
		return
	}
	for i, f := range o.flows {
		want := tc.flows[i]
		if f.objects != want.objects {
			o.issue("对象误配")
		}
		if f.path != want.path {
			o.issue("环节顺序误配")
		}
		if f.load != want.load {
			o.issue("附件档误配")
		}
		if f.shift != want.shift {
			o.issue("班次误配")
		}
	}
}
