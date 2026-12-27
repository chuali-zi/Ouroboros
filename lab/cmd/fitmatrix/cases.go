package main

import "fmt"

// The left and right sides are hand-authored examples. No application
// dictionary, classifier or stored adapter output supplies the labels.
type flow struct {
	// Empty names mean a required fallback for this part of the workflow.
	objects, path, load, shift string
}

const (
	basic      = "标准档"
	small      = "少量附件"
	normal     = "常规附件"
	large      = "较多附件"
	one        = "通用交接"
	two        = "两班交接"
	three      = "三班交接"
	headers    = "两个以上独立行业字段类别"
	stated     = "行业列明确指定"
	joined     = "行业线索与重复业务类别相符"
	manual     = "使用者确认行业"
	mixed      = "跨业冲突"
	weak       = "线索不足"
	foreign    = "行业未收录"
	clash      = "专用环节冲突"
	fragmented = "分组不可靠"
	malformed  = "格式冲突"
)

type pair struct {
	sector, anchors string
	left, right     batch
	a, b            flow
	fallback        flow
}

// A and B are listed in expected output order even when B is the first
// or largest cohort. Each pair has different asset, route, shift and load.
var choices = []pair{
	{"mining", "矿区 井筒",
		batch{6, "drainage-pump", "shift-handover inspection drainage-review archive", 13, "morning night"},
		batch{3, "haul-truck", "shift-handover haulage-handover archive", 4, "night"},
		flow{"排水泵组", "班次交接 设备巡检 排水复核 交接归档", large, two},
		flow{"矿用运输车", "班次交接 运输交接 交接归档", small, one},
		flow{"采区巡检设备 矿区作业设备", "班次交接 设备巡检 检修复查 交接归档", basic, one}},
	{"logistics", "仓库编号 拣货波次",
		batch{6, "pallet", "receiving putaway picking dispatch", 5, "早班 夜班"},
		batch{3, "tote", "receiving packing dispatch", 0, "早班"},
		flow{"整托货位", "收货登记 上架核对 拣配复核 发运交接", normal, two},
		flow{"周转箱组", "收货登记 装箱复核 发运交接", small, one},
		flow{"仓配周转箱 收发托盘", "收货登记 上架核对 拣配复核 发运交接", basic, one}},
	{"manufacturing", "车间 产线",
		batch{6, "press", "material-issue first-article final-check handover", 12, "早班 夜班"},
		batch{3, "assembly-cell", "material-issue process-review handover", 13, "早班"},
		flow{"冲压工位", "生产领料 首件确认 成品复核 完工交接", normal, two},
		flow{"装配单元", "生产领料 工序巡检 完工交接", large, one},
		flow{"加工机组 装配工位", "生产领料 首件确认 工序巡检 完工交接", basic, one}},
	{"medical", "院区 设备科",
		batch{6, "transport-cart", "receipt checkout return archive", 3, "早班 夜班"},
		batch{3, "equipment-cabinet", "receipt service-review archive", 10, "早班"},
		flow{"转运推车", "到库登记 科室领用 归还复查 资产归档", small, two},
		flow{"器材储存柜", "到库登记 保养核对 资产归档", normal, one},
		flow{"后勤转运设备 院内设备柜", "到库登记 科室领用 归还复查 资产归档", basic, one}},
}

type trial struct {
	equivalent             string // expected to match every output of this earlier reference
	references             []string
	id, area, reason       string
	source                 *specimen
	sector, method, option string
	flows                  []flow
	omitted, unlinked      bool
	refusal                string
}

type suite []*trial

func (s *suite) add(id, area, reason string, data *specimen, t pair, wants ...flow) *trial {
	x := &trial{id: id, area: area, reason: reason, source: data, sector: t.sector, method: headers, option: "auto", flows: wants}
	*s = append(*s, x)
	return x
}

func (s *suite) stop(id, area, reason string, data *specimen, refusal string) *trial {
	x := s.add(id, area, reason, data, pair{})
	x.method = ""
	x.refusal = refusal
	return x
}

func cases() suite {
	var s suite
	for _, p := range choices {
		id := p.sector
		s.add(id+"-a", "单线与双线", "仅甲线", table(p.anchors).add(p.left), p, p.a)
		s.add(id+"-b", "单线与双线", "仅乙线", table(p.anchors).add(p.right), p, p.b)
		for _, n := range []int{3, 6, 15} {
			b := p.right
			b.n = n
			s.add(fmt.Sprintf("%s-ab-%d", id, n), "单线与双线", fmt.Sprintf("乙线先出现，甲乙为 6 比 %d", n), table(p.anchors).add(b).add(p.left), p, p.a, p.b).references = []string{id + "-a", id + "-b"}
		}
		s.add(id+"-empty", "行业证据", "仅给两个不同家族字段", &specimen{fields: table(p.anchors).fields[:2]}, p, flow{"", "", basic, one})
		s.add(id+"-explicit", "行业证据", "只用行业列确认归属", table("").add(p.right).column("行业", id), p, p.b).method = stated
		s.add(id+"-hint", "行业证据", "一个行业字段和重复类别", table(table(p.anchors).fields[0]).add(p.left), p, p.a).method = joined
		x := s.add(id+"-confirmed", "行业证据", "业务表头由使用者确认", table(""), p, flow{"", "", basic, one})
		x.option, x.method = id, manual
		for _, other := range choices {
			if id == other.sector {
				continue
			}
			name := id + "-vs-" + other.sector
			s.stop(name+"-head", "跨行业", "行业列与表头相反", table(p.anchors).add(p.left).column("行业", other.sector), mixed)
			s.stop(name+"-force", "跨行业", "手动选择与表头相反", table(p.anchors).add(p.right), mixed).option = other.sector
			s.stop(name+"-route", "跨行业", "表头下仅有另一行业的完整路线", table(p.anchors).add(other.left), mixed)
			s.stop(name+"-branch", "跨行业", "主线混入其他行业的完整分支", table(p.anchors).add(p.left).add(other.right), mixed)
		}
	}
	mine := choices[0]
	s.stop("one-family", "行业证据", "矿区、采区不算两个独立线索", table("矿区 采区"), weak)
	s.stop("comments", "行业证据", "只有员工和自由文本", table("").add(mine.left).remove("工单号").remove("环节").remove("设备类型").remove("步骤号").remove("班次").remove("附件数"), weak).option = "mining"
	s.stop("unknown", "行业证据", "未收录的行业不采用近义类", table(mine.anchors).add(mine.left).column("行业", "合成未知业务"), foreign)
	s.stop("conflicting-columns", "行业证据", "两个工单编号字段", table(mine.anchors).add(mine.left).column("case_id", marker+"ID"), malformed)
	s.stop("mixed-fields", "行业证据", "跨业表头", table("矿区 设备科"), mixed)
	s.stop("strong-minority", "行业证据", "单个明确跨业类别", table(mine.anchors).add(mine.left).also(0, "设备类型", "医疗器械"), mixed)
	s.borders(mine)
	s.equipment(mine)
	s.branchLimit(mine)
	s.commonPaths()
	s.identifiers()
	return s
}
