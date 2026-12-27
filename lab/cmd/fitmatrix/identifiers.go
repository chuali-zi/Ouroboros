package main

import "strings"

const (
	stationConflict  = "站点冲突"
	missingPartition = "分区无效"
	partitionField   = "工单分区"
)

// Both sites create orders 1,2,3 independently. The two real paths use
// slots 1,2,4 and 1,3,4. Joining them solely by the local reference can
// produce a new four-step path that no order actually followed.
type localOrders struct {
	sector               pair
	asset, first, second string
	a, b                 flow
}

var locations = []localOrders{
	{choices[0], "排水泵", "交接班 巡检 归档", "交接班 排水巡检 归档",
		flow{"排水泵组", "班次交接 设备巡检 交接归档", small, one},
		flow{"排水泵组", "班次交接 排水复核 交接归档", small, one}},
	{choices[1], "托盘", "收货 拣货 发运", "收货 装箱 发运",
		flow{"整托货位", "收货登记 拣配复核 发运交接", small, one},
		flow{"整托货位", "收货登记 装箱复核 发运交接", small, one}},
	{choices[2], "冲床", "领料 过程检查 完工", "领料 终检 完工",
		flow{"冲压工位", "生产领料 工序巡检 完工交接", small, one},
		flow{"冲压工位", "生产领料 成品复核 完工交接", small, one}},
	{choices[3], "转运车", "收件 保养 归档", "收件 归还 归档",
		flow{"转运推车", "到库登记 保养核对 资产归档", small, one},
		flow{"转运推车", "到库登记 归还复查 资产归档", small, one}},
}

func (q localOrders) sample(other localOrders, overlap int, partition bool) *specimen {
	d := table(q.sector.anchors).add(batch{3, q.asset, q.first, 2, "早班"}).add(batch{3, other.asset, other.second, 2, "早班"})
	if partition {
		d.column(partitionField, marker+"PART-A")
	}
	for i, r := range d.rows {
		side := "A"
		if i >= 9 {
			side = "B"
			if i-9 < 3*overlap {
				r["工单号"] = d.rows[i-9]["工单号"]
			}
			if partition {
				r[partitionField] = marker + "PART-B"
			}
			if i%3 == 1 {
				r["步骤号"] = "3"
			}
		}
		if i%3 == 2 {
			r["步骤号"] = "4"
		}
		r[d.fields[0]] = marker + "SITE-" + side
	}
	return d
}

func (s *suite) identifiers() {
	const joins = "跨站编号"
	for i, q := range locations {
		p := q.sector
		prefix := "ids-" + p.sector + "-"
		unique := prefix + "unique"
		s.add(unique, joins, "全表唯一编号，保留真实的两条三步流程", q.sample(q, 0, false), p, q.a, q.b)
		s.stop(prefix+"local", joins, "两站重号，互补步骤不能拼成新流程", q.sample(q, 3, false), stationConflict)
		s.add(prefix+"scoped", joins, "按匿名分区恢复两条流程", q.sample(q, 3, true), p, q.a, q.b).equivalent = unique
		site := strings.Fields(p.anchors)[0]
		s.add(prefix+"private", joins, "无站点值，仅保留匿名分区", q.sample(q, 3, true).column(site, ""), p, q.a, q.b).equivalent = unique
		gap := q.sample(q, 3, true).column(site, "")
		gap.rows[1][partitionField] = ""
		s.stop(prefix+"missing", joins, "有编号的单行缺少匿名分区", gap, missingPartition)
		next := locations[(i+1)%len(locations)]
		s.stop(prefix+"mixed", joins, "匿名分区还原出另一行业的完整路线", q.sample(next, 3, true), mixed)
	}

	const area = "编号边界"
	q := locations[0]
	p := q.sector
	const reference = "ids-mining-unique"
	s.stop("ids-partial", area, "两站只有一处编号重叠", q.sample(q, 1, false), stationConflict)
	sparse := q.sample(q, 3, false)
	for i, r := range sparse.rows {
		if i%3 != 0 {
			r["矿区"] = ""
		}
	}
	s.stop("ids-first-only", area, "站点只填在每单首行", sparse, stationConflict)
	s.stop("ids-reused", area, "两站重号且分区值也相同", q.sample(q, 3, true).column(partitionField, marker+"REUSED"), stationConflict)
	s.stop("ids-blank", area, "分区全为空白", q.sample(q, 3, true).column("矿区", "").column(partitionField, "  "), missingPartition)
	s.stop("ids-alias", area, "同表有两个分区字段", q.sample(q, 3, true).column("case_namespace", marker+"ALIAS"), malformed)
	// Values do not start with marker, so identity substitution keeps
	// these exact lengths. The marker at the end still detects disclosure.
	limit := q.sample(q, 3, true)
	for i, r := range limit.rows {
		r[partitionField] = strings.Repeat([]string{"a", "b"}[i/9], 512-len(marker)) + marker
	}
	s.add("ids-limit", area, "分区长度恰好 512 字节", limit, p, q.a, q.b).equivalent = reference
	s.stop("ids-too-long", area, "分区超过 512 字节", q.sample(q, 3, true).column(partitionField, strings.Repeat("x", 513-len(marker))+marker), missingPartition)
	unlinked := q.sample(q, 3, true).also(0, "工单号", "")
	unlinked.rows[len(unlinked.rows)-1][partitionField] = ""
	s.add("ids-unlinked", area, "额外记录同时缺少编号与分区", unlinked, p, q.a, q.b).unlinked = true

	sameID := func() *specimen {
		return table(p.anchors).add(batch{3, q.asset, q.first, 2, "早班"}).column("工单号", marker+"SAME").column(partitionField, marker+"ONE")
	}
	s.add("ids-repeated", area, "同分区同编号反复出现只算一张", sameID(), p, flow{"", "", basic, one})
	separate := sameID()
	for i, r := range separate.rows {
		r[partitionField] = marker + "PART-" + []string{"A", "B", "C"}[i/3]
	}
	s.add("ids-three", area, "三个独立分区使用同一编号", separate, p, q.a)
	delimiters := q.sample(q, 3, true)
	for i, r := range delimiters.rows {
		r[partitionField] = marker + "A"
		if i < 9 {
			r["工单号"] = "B|" + r["工单号"]
		} else {
			r[partitionField] += "|B"
		}
	}
	s.add("ids-delimiter", area, "分区或编号中包含分隔符", delimiters, p, q.a, q.b).equivalent = reference
	s.stop("ids-cross", area, "另一行业的记录因跨站重号无法归并", q.sample(locations[3], 3, false), stationConflict)

	samePath := func(partition bool) *specimen {
		b := q
		b.second, b.asset = q.first, "矿卡"
		d := q.sample(b, 3, partition)
		for i, r := range d.rows {
			if i < 9 {
				r["附件数"] = "18"
			} else if i%3 == 1 {
				r["步骤号"] = "2"
			}
		}
		return d
	}
	s.stop("ids-same-path", area, "同序异档的两个对象重复编号", samePath(false), stationConflict)
	s.add("ids-same-scoped", area, "分区后同序异档各自保留", samePath(true), p,
		flow{"排水泵组", q.a.path, large, one}, flow{"矿用运输车", q.a.path, small, one}).equivalent = "same-origin"

	// A real transfer can be indistinguishable from recycled station IDs.
	// Record that conservative refusal as a cost, not a malicious label.
	for _, field := range []string{"矿区", "井筒"} {
		d := table(p.anchors).add(batch{3, q.asset, q.first, 2, "早班"})
		for i, r := range d.rows {
			if i%3 == 2 {
				r[field] = marker + "END"
			}
		}
		if field == "矿区" {
			s.stop("ids-transfer", area, "真实跨站也须先确认全表唯一", d, stationConflict)
		} else {
			s.add("ids-secondary", area, "单内改变井筒，不改变站点与编号", d, p, q.a)
		}
	}
}
