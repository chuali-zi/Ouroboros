package main

import "fmt"

// Independent business labels for cohorts sharing precisely the same
// ordered events. Only the object, work volume and shift pattern differ.
func (s *suite) commonPaths() {
	const area = "同序业务"
	for _, p := range choices {
		route := map[string][2]string{
			"mining":        {"shift-handover inspection archive", "班次交接 设备巡检 交接归档"},
			"logistics":     {"receiving picking dispatch", "收货登记 拣配复核 发运交接"},
			"manufacturing": {"material-issue process-review handover", "生产领料 工序巡检 完工交接"},
			"medical":       {"receipt service-review archive", "到库登记 保养核对 资产归档"},
		}[p.sector]
		p.left.events, p.right.events = route[0], route[0]
		p.a.path, p.b.path = route[1], route[1]
		p.left.n, p.left.shifts, p.a.shift = 9, "早班 中班 夜班", three
		p.right.n, p.right.shifts, p.b.shift = 6, "白班 夜班", two
		prefix := p.sector + "-same-"
		s.add(prefix+"a", area, "同序独立基准甲", table(p.anchors).add(p.left), p, p.a)
		s.add(prefix+"b", area, "同序独立基准乙", table(p.anchors).add(p.right), p, p.b)
		x := s.add(prefix+"split", area, "同序不同对象，两个稳定附件档", table(p.anchors).add(p.right).add(p.left), p, p.a, p.b)
		x.references = []string{prefix + "a", prefix + "b"}
		same := p.right
		same.attachments = p.left.attachments
		s.add(prefix+"equal", area, "同序不同对象，附件档相同", table(p.anchors).add(same).add(p.left), p,
			flow{p.a.objects + " " + p.b.objects, p.a.path, p.a.load, three})
	}

	p := choices[0]
	const path = "班次交接 设备巡检 交接归档"
	const events = "交班登记 巡检 班后归档"
	pump := batch{3, "排水泵", events, 18, "夜班"}
	truck := batch{3, "矿卡", events, 2, "早班"}
	fan := func(n, v int) batch { return batch{n, "通风机", events, v, "夜班"} }
	a := flow{"排水泵组", path, large, one}
	b := flow{"矿用运输车", path, small, one}
	c := flow{"通风机组", path, normal, one}
	mixed := flow{"排水泵组 矿用运输车", path, basic, two}
	both := func() *specimen { return table(p.anchors).add(truck).add(pump) }
	const edge = "同序边界"
	s.add("same-origin", edge, "六张矿卡小档，三张泵组大档", both().add(truck), p, a, b)
	low := pump
	low.attachments = 4
	s.add("same-shift", edge, "班次不同，同一附件档内数量不同", table(p.anchors).add(truck).add(low), p, flow{mixed.objects, path, small, two})
	rare := pump
	rare.n = 2
	s.add("same-rare", edge, "大档对象仅有两单", table(p.anchors).add(rare).add(truck).add(truck), p, b)
	s.add("same-unstable", edge, "大档对象有一单跨档，只有小档稳定", both().also(9, "附件数", "1"), p, mixed)
	without := both()
	for _, r := range without.rows[9:] {
		r["附件数"] = ""
	}
	s.add("same-no-load", edge, "大档对象未提供附件数", without, p, mixed)
	s.stop("same-unknown", edge, "两类异档外有未知对象", both().add(batch{1, "未知设备", events, 2, "早班"}), fragmented)
	s.stop("same-multiple", edge, "两类异档外有一张单关联两个对象", both().add(fan(1, 9)).also(18, "设备类型", "矿卡"), fragmented)
	s.add("same-alias", edge, "一张单中出现两个同义设备名", both().also(1, "设备类型", "矿用卡车"), p, a, b)
	s.stop("same-small-third", edge, "第三类设备仅两单", both().add(fan(2, 8)), fragmented)
	s.add("same-third", edge, "三类各有三单且档位不同", both().add(fan(3, 8)), p, a, c, b)
	s.add("same-shared", edge, "三类设备，其中两类附件档相同", both().add(fan(3, 2)), p, a, flow{c.objects, path, small, one}, b)
	s.add("same-boundary", edge, "第三类档位占 4/6", both().add(fan(4, 8)).add(fan(2, 15)), p, a, c, b)
	s.stop("same-below", edge, "第三类档位仅占 3/5", both().add(fan(3, 8)).add(fan(2, 15)), fragmented)
	s.stop("same-dispute", edge, "第三类三单中有一单跨档", both().add(fan(3, 8)).also(18, "附件数", "1"), fragmented)
	s.add("same-loading", edge, "同一专用环节中的两类相容设备",
		table(p.anchors).add(batch{3, "电铲", "交接班 采装巡检 归档", 19, "夜班"}).add(batch{3, "矿卡", "交接班 采装巡检 归档", 3, "早班"}), p,
		flow{"矿用运输车", "班次交接 采装复核 交接归档", small, one}, flow{"采装设备", "班次交接 采装复核 交接归档", large, one})
	wrong := both()
	for _, r := range wrong.rows {
		if r["步骤号"] == "2" {
			r["环节"] = "排水巡检"
		}
	}
	s.stop("same-incompatible", edge, "同序拆分不能越过专用环节判断", wrong, clash)
	s.add("same-extra-path", edge, "同一路线内拆两组，保留另一条运输路线", both().add(p.right), p, a, b, p.b)
	s.add("same-drop", edge, "另有证据不足的路线", both().add(batch{1, "风机", "接班 通风检查 归档", 3, "夜班"}), p, a, b).omitted = true
	s.add("same-empty-id", edge, "另有未提供工单编号的记录", both().also(1, "工单号", ""), p, a, b).unlinked = true
	s.add("same-no-steps", edge, "无完整顺序不按对象拆分", both().remove("步骤号"), p, flow{mixed.objects, "", basic, two})
	otherTruck, otherPump := truck, pump
	otherTruck.n, otherTruck.attachments = 2, 18
	otherPump.n, otherPump.attachments = 2, 2
	s.add("same-balanced", edge, "两类各有 4/6 支持不同档位",
		both().add(batch{1, "矿卡", events, 3, "早班"}).add(batch{1, "排水泵", events, 15, "夜班"}).add(otherTruck).add(otherPump), p, a, b)
	s.stop("same-no-partial", edge, "已有其他完整路线，当前顺序内含稀有第三类", both().add(fan(1, 5)).add(p.right), fragmented)
	s.add("same-single-class", edge, "一个对象的两种档位不足以拆分", table(p.anchors).add(low).add(low).add(pump), p, flow{a.objects, path, small, one})
	for n := 7; n <= 9; n++ {
		data := both().add(fan(3, 9)).add(batch{3, "皮带机", events, 5, "早班"}).add(batch{3, "破碎机", events, 2, "早班"}).
			add(batch{3, "提升机", events, 15, "早班"}).add(batch{3, "电铲", events, 5, "早班"})
		answer := []flow{a, c, b, {"矿石输送线", path, normal, one}, {"破碎设备", path, small, one}, {"提升设备", path, large, one}, {"采装设备", path, normal, one}}
		if n >= 8 {
			data.add(p.right)
			answer = append(answer, p.b)
		}
		if n == 9 {
			data.add(p.left)
		}
		id, note := fmt.Sprintf("same-total-%d", n), fmt.Sprintf("同序对象与其他路线共 %d 组", n)
		if n == 9 {
			s.stop(id, edge, note, data, fragmented)
		} else {
			s.add(id, edge, note, data, p, answer...)
		}
	}
}
