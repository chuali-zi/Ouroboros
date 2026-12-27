package main

import (
	"fmt"
	"strings"
)

func (s *suite) borders(p pair) {
	const area = "证据边界"
	blank := flow{"", "", basic, one}
	// Keep the source and expected grade independent. In particular, the
	// load is not derived from the input by copying a production formula.
	for _, r := range []struct {
		n    int
		want flow
	}{{1, blank}, {2, blank}, {3, p.b}} {
		b := batch{r.n, "矿卡", "班次交接 运输交接 交接归档", 1, "晚班"}
		s.add(fmt.Sprintf("distinct-%d", r.n), area, fmt.Sprintf("%d 张不同单重复出现", r.n), table(p.anchors).add(b), p, r.want)
	}
	s.add("no-id", area, "没有关联列", table(p.anchors).add(p.right).remove("工单号"), p, blank)
	s.add("blank-id", area, "已知工单之外还有空编号", table(p.anchors).add(p.right).also(0, "工单号", ""), p, p.b).unlinked = true
	s.add("unknown-object", area, "保留可信顺序，对象使用通用类", table(p.anchors).add(p.right).column("设备类型", "未知设备"), p, flow{"", p.b.path, small, one})
	s.add("no-stage", area, "没有事件顺序列", table(p.anchors).add(p.right).remove("步骤号"), p, flow{p.b.objects, "", small, one})
	for _, c := range []struct{ id, what, key, value string }{
		{"same-position", "同序号不同步骤", "环节", "检修复核"},
		{"unknown-stage", "未收录的环节", "环节", "外部调度"},
		{"zero-position", "序号为零", "步骤号", "0"},
		{"out-of-range", "序号过大", "步骤号", "256"},
		{"repeated-stage", "同一环节出现在两个位置", "步骤号", "4"},
	} {
		d := table(p.anchors).add(p.right)
		for i := 0; i < 3; i++ {
			d.also(3*i+1, c.key, c.value)
		}
		s.add(c.id, area, c.what, d, p, flow{p.b.objects, "", small, one})
	}
	synonyms := table(p.anchors).add(batch{3, "矿卡", "接班 运输交接 归档", 4, "晚班"})
	for i := 0; i < 3; i++ {
		synonyms.also(3*i+2, "环节", "交接归档")
	}
	s.add("synonyms", area, "同一位置出现本行业同义环节", synonyms, p, p.b)
	// Three cases support a preserved load, even if some others disagree.
	for _, r := range []struct {
		n, m int
		load string
	}{
		{3, 2, basic}, {4, 2, small}, {3, 3, basic}, {2, 4, large},
	} {
		a, b := p.right, p.right
		a.n, b.n, b.attachments = r.n, r.m, 13
		s.add(fmt.Sprintf("volume-%d-%d", r.n, r.m), area, fmt.Sprintf("小档与大档 %d 比 %d", r.n, r.m),
			table(p.anchors).add(a).add(b), p, flow{p.b.objects, p.b.path, r.load, one})
	}
	s.add("changing-load", area, "一单中的附件跨档不计票", table(p.anchors).add(p.right).also(0, "附件数", "13"), p, flow{p.b.objects, p.b.path, basic, one})
	for _, r := range []struct {
		n     int
		shift string
	}{{5, one}, {6, two}, {8, two}, {9, three}} {
		b := p.right
		b.n = r.n
		b.shifts = "早班 中班 夜班"
		if r.n <= 6 {
			b.shifts = "早班 夜班"
		}
		s.add(fmt.Sprintf("shift-%d", r.n), area, fmt.Sprintf("%d 张单的班次支持门槛", r.n),
			table(p.anchors).add(b), p, flow{p.b.objects, p.b.path, small, r.shift})
	}
	// A supported route can include several eligible object categories. A
	// two-case class must never piggyback on the three-case one.
	a := batch{3, "矿卡", "交接班 巡检 归档", 4, "早班"}
	b := batch{2, "矿用通风机", "交接班 巡检 归档", 4, "早班"}
	s.add("class-2", area, "同路线少数类别只有两张单", table(p.anchors).add(a).add(b), p, flow{"矿用运输车", "班次交接 设备巡检 交接归档", small, one})
	b.n = 3
	s.add("class-3", area, "同路线两个类别都达到三张单", table(p.anchors).add(a).add(b), p, flow{"通风机组 矿用运输车", "班次交接 设备巡检 交接归档", small, one})

	const coverage = "分组边界"
	bad := batch{2, "未知设备", "登记 未知环节 结束", 13, "早班"}
	s.add("single-3-of-5", coverage, "唯一完整流程占 3/5", table(p.anchors).add(p.right).add(bad), p, flow{p.b.objects, "", basic, one})
	truck := p.right
	truck.n = 4
	s.add("single-4-of-6", coverage, "唯一完整流程恰占 2/3", table(p.anchors).add(truck).add(bad), p, p.b).omitted = true
	pump := p.left
	pump.n = 3
	bad.n = 3
	short := flow{p.a.objects, p.a.path, large, one}
	s.add("dual-6-of-9", coverage, "两条完整流程恰占 2/3", table(p.anchors).add(pump).add(bad).add(p.right), p, short, p.b).omitted = true
	bad.n = 4
	s.stop("dual-6-of-10", coverage, "两条完整流程只占 3/5", table(p.anchors).add(pump).add(bad).add(p.right), fragmented)
	truck.n = 2
	s.add("undersampled", coverage, "次要流程只有两张单", table(p.anchors).add(p.left).add(truck), p, p.a).omitted = true
	flip := batch{3, "井下排水泵", "交接班 排水巡检 巡检 归档", 4, "白班"}
	s.add("flip", coverage, "同对象同环节集合，仅顺序不同", table(p.anchors).add(flip).add(p.left), p, p.a, flow{"排水泵组", "班次交接 排水复核 设备巡检 交接归档", small, one})
	s.stop("incompatible", coverage, "无已知设备时排水与通风无共同对象",
		table(p.anchors).add(batch{3, "未知设备", "交接班 排水巡检 通风复核 归档", 4, "早班"}), clash)
	s.stop("one-bad-branch", coverage, "同表含不相容分支时不保留其他产物",
		table(p.anchors).add(p.left).add(batch{3, "井下排水泵", "接班 车辆交接 归档", 4, "夜班"}), clash)
	s.stop("route-only", coverage, "仅有完整环节，无独立行业线索",
		table("").add(batch{3, "", "receipt service-review archive", 4, "早班"}), weak)
}

func (s *suite) equipment(p pair) {
	// The four-letter compatibility lists are explicit business labels.
	// P=pump room, V=ventilation, L=loading, H=haulage.
	assets := []struct{ key, alias, label, allow string }{
		{"pump", "排水泵", "排水泵组", "P"},
		{"fan", "风机", "通风机组", "V"},
		{"truck", "矿卡", "矿用运输车", "LH"},
		{"conveyor", "皮带机", "矿石输送线", "H"},
		{"crusher", "破碎机", "破碎设备", ""},
		{"hoist", "提升机", "提升设备", ""},
		{"shovel", "电铲", "采装设备", "LH"},
	}
	for _, role := range []struct{ code, in, out string }{
		{"P", "泵房巡检", "排水复核"}, {"V", "通风检查", "通风复核"}, {"L", "采装交接", "采装复核"}, {"H", "车辆交接", "运输交接"},
	} {
		for _, asset := range assets {
			d := table(p.anchors).add(batch{3, asset.alias, "接班 " + role.in + " 归档", 5, "早班"})
			id, reason := "match-"+role.code+"-"+asset.key, role.out+"与"+asset.label
			if strings.Contains(asset.allow, role.code) {
				s.add(id, "矿业专用环节", reason, d, p, flow{asset.label, "班次交接 " + role.out + " 交接归档", normal, one})
			} else {
				s.stop(id, "矿业专用环节", reason, d, clash)
			}
		}
	}
}

func (s *suite) branchLimit(p pair) {
	paths := []struct{ asset, in, label, path string }{
		{"风机", "巡检 通风检查", "通风机组", "设备巡检 通风复核"},
		{"排水泵", "巡检 排水检查", "排水泵组", "设备巡检 排水复核"},
		{"电铲", "巡检 采装巡检", "采装设备", "设备巡检 采装复核"},
		{"矿卡", "巡检 车辆交接", "矿用运输车", "设备巡检 运输交接"},
		{"提升机", "巡检 维修复核", "提升设备", "设备巡检 检修复查"},
		{"破碎机", "巡检", "破碎设备", "设备巡检"},
		{"风机", "通风检查", "通风机组", "通风复核"},
		{"排水泵", "排水检查", "排水泵组", "排水复核"},
		{"矿卡", "车辆交接", "矿用运输车", "运输交接"},
	}
	for n := 3; n <= 9; n++ {
		data := table(p.anchors)
		var flows []flow
		for i := n - 1; i >= 0; i-- {
			x := paths[i]
			data.add(batch{3, x.asset, "交班登记 " + x.in + " 班后归档", 7, "晚班"})
		}
		for _, x := range paths[:n] {
			flows = append(flows, flow{x.label, "班次交接 " + x.path + " 交接归档", normal, one})
		}
		id, reason := fmt.Sprintf("branches-%d", n), fmt.Sprintf("%d 条完整流程，输入倒序", n)
		if n == 9 {
			s.stop(id, "分组边界", reason, data, fragmented)
		} else {
			s.add(id, "分组边界", reason, data, p, flows...)
		}
	}
}
