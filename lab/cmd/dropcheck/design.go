package main

// Workflow labels, case counts, and expectations are fixed before invoking
// renew. The lab never imports the intake, adapter or sensitivity packages.
type route struct {
	domain, asset string
	steps         []string
}

var (
	haul    = route{"矿业", "矿用运输车", []string{"班次交接", "运输交接", "交接归档"}}
	drain   = route{"矿业", "排水泵组", []string{"班次交接", "设备巡检", "排水复核", "交接归档"}}
	stock   = route{"仓储物流", "周转箱组", []string{"收货登记", "上架核对", "拣配复核", "装箱复核", "发运交接"}}
	factory = route{"制造业", "成型工位", []string{"生产领料", "首件确认", "工序巡检", "成品复核", "完工交接"}}
	medical = route{"医疗设备后勤", "转运推车", []string{"到库登记", "科室领用", "保养核对", "归还复查", "资产归档"}}
)

type ticket struct {
	route
	load, shift      string
	countAt, shiftAt int // bit sets indicate which steps carry the nonblank values
	alias            bool
}

func orders(r route, n int, load, shift string) []ticket {
	out := make([]ticket, n)
	last := 1 << (len(r.steps) - 1)
	for i := range out {
		out[i] = ticket{r, load, shift, last, last, false}
	}
	return out
}

func lines(pumps, trucks int, shared bool) []ticket {
	a, b := drain, haul
	if shared {
		common := []string{"班次交接", "设备巡检", "交接归档"}
		a.steps, b.steps = common, common
	}
	return append(orders(a, pumps, "18", "夜班"), orders(b, trucks, "3", "早班")...)
}

// Seven nonempty step masks for each of two optional fields on a three-step
// route. Every order has the same business-level load and shift. In the
// 32-class control the last order uses aliases and another count in-bin.
func boundary(distinct int) []ticket {
	items := orders(haul, 33, "3", "早班")
	for i := range items {
		k := i % distinct
		items[i].countAt = k%7 + 1
		items[i].shiftAt = k/7 + 1
	}
	if distinct == 32 {
		items[32].load = "4"
		items[32].alias = true
	}
	return items
}

type format struct {
	partitioned, timed, mapped bool
	fault                      string
}

type trial struct {
	id, condition string
	items         []ticket
	style         format
	base          string
	variant       int
	normal, state string
	equal         int // deletions that independently export the same candidate bytes
}

func design() []trial {
	plain := format{}
	mapped := format{partitioned: true, mapped: true}
	timed := format{timed: true, mapped: true}
	low := func() []ticket { return orders(haul, 4, "3", "早班") }
	health := func() []ticket { return orders(medical, 4, "3", "夜班") }
	regular := orders(stock, 4, "8", "中班")
	regular[3].load = "18"
	twoShifts := append(orders(factory, 3, "8", "早班"), orders(factory, 3, "8", "夜班")...)
	margin := append(orders(stock, 4, "18", "中班"), orders(stock, 2, "3", "中班")...)
	pool := lines(3, 3, true)
	for i := range pool {
		pool[i].load = "3"
		pool[i].shift = "早班"
	}
	fan := route{"矿业", "通风机组", []string{"班次交接", "设备巡检", "交接归档"}}
	three := append(lines(3, 3, true), orders(fan, 3, "8", "中班")...)
	missing := low()
	missing[0].shiftAt = 0
	return []trial{
		{"A01", "运输四单，任减一单仍足三单", low(), plain, "", 0, "initial", "stable", 4},
		{"A02", "排水三单，减一单触发基础流程", orders(drain, 3, "18", "夜班"), plain, "", 0, "initial", "changed", 0},
		{"A03", "仓储三单常规一单较多，退档只改变报告", regular, plain, "", 0, "initial", "changed", 1},
		{"A04", "制造早夜各三单，任减一单失去两班", twoShifts, plain, "", 0, "initial", "changed", 0},
		{"A05", "设备后勤四单，本地编码和跨日时间", health(), timed, "", 0, "initial", "stable", 4},
		{"A06", "仓储六单，四单支持较多附件", margin, format{timed: true}, "", 0, "initial", "changed", 2},

		{"B01", "同号分区的排水与运输各四单", lines(4, 4, false), format{partitioned: true}, "", 0, "initial", "stable", 8},
		{"B02", "排水三单运输四单，换变体并核旧批", lines(3, 4, false), mapped, "B01", 2, "variant", "changed", 4},
		{"B03", "同序两档各三单，余下类别的档位也变", lines(3, 3, true), plain, "", 0, "initial", "changed", 0},
		{"B04", "同一双线旧批，重号分区改用本地编码", lines(4, 4, false), mapped, "B01", 0, "same", "stable", 8},
		{"B05", "同序同档共用单线，减一单改变设备集合", pool, plain, "", 0, "initial", "changed", 0},
		{"B06", "同序三设备三档，删一单后无法可靠拆分", three, plain, "", 0, "initial", "changed", 0},
		{"B07", "设备后勤沿用旧批，编码与时区下换变体", health(), timed, "A05", 3, "variant", "stable", 4},

		{"C01", "原表已有一张单缺班次", missing, plain, "", 0, "review", "deferred", 1},
		{"C02", "行业与制造业旧批不一致", low(), plain, "A04", 0, "review", "deferred", 0},
		{"C03", "两张单的原表已经回退", orders(haul, 2, "3", "早班"), plain, "", 0, "review", "deferred", 0},

		{"D01", "三十三单，规范化后恰好三十二种", boundary(32), plain, "", 0, "initial", "stable", 33},
		{"D02", "三十三单，规范化后有三十三种", boundary(33), plain, "", 0, "initial", "limited", 33},

		{"E01", "普通入口不能请求删单检查", low(), format{fault: "ordinary"}, "", 0, "initial", "usage", -1},
		{"E02", "同一张单有并列时刻", low(), format{fault: "tie", timed: true}, "", 0, "invalid", "invalid", -1},
		{"E03", "本地编码表中没有该动作", low(), format{fault: "unknown", mapped: true}, "", 0, "invalid", "invalid", -1},
		{"E04", "重号分区漏填一行", lines(4, 4, false), format{fault: "partition", partitioned: true}, "", 0, "invalid", "invalid", -1},
	}
}
