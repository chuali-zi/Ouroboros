package main

import "slices"

// These labels specify the intended business result in advance. Each
// label also requires an exact profile shape (see inspect.go).
const (
	wrongID    = "拒绝·异种单据"
	weak       = "拒绝·行业不足"
	cross      = "拒绝·跨行业"
	mismatch   = "拒绝·专岗冲突"
	unclear    = "拒绝·分组歧义"
	baseLog    = "仓储基础"
	orderLog   = "收货拣配发运"
	baseMed    = "医疗后勤基础"
	baseMine   = "矿业基础"
	pumpDrain  = "泵排水少量"
	pumpStd    = "泵巡检标准"
	pumpLight  = "泵巡检少量"
	truckStd   = "矿卡巡检标准"
	truckLight = "矿卡巡检少量"
	truckHeavy = "矿卡巡检较多"
	split      = pumpLight + "+" + truckHeavy
	partial    = "范围提示"
	missing    = "缺号提示"
)

type trial struct {
	id, family, description string
	input                   []byte
	want, notice            string
}

func design() []trial {
	var all []trial
	section := "编号含义"
	add := func(id, desc string, data []byte, want, notice string) {
		all = append(all, trial{id, section, desc, data, want, notice})
	}
	add("id-cross", "入库和出库共用 1 至 3", warehouse("cross"), wrongID, "")
	add("id-same", "显式填写同一分区仍重号", warehouse("same"), wrongID, "")
	add("id-one", "仅一号相撞并倒置行序", warehouse("one"), wrongID, "")
	add("id-generic", "通用工单号与出库单号重号", warehouse("generic"), wrongID, "")
	add("id-separate", "分区分别为甲乙", warehouse("separate"), baseLog, "")
	add("id-unique", "出库单号改为 101 至 103", warehouse("unique"), baseLog, "")
	add("id-alias", "三步混用中英文工单号同义词", warehouse("aliases"), orderLog, "")
	add("id-uniform", "三步统一工单号", warehouse("uniform"), orderLog, "")

	section = "表头与行业"
	add("field-alias", "托盘号与 pallet id", sheet{{"托盘号", "pallet id"}}.csv(), weak, "")
	add("field-two", "托盘号与波次号", sheet{{"托盘号", "波次号"}}.csv(), baseLog, "")
	add("field-en", "pallet id 与波次号", sheet{{"pallet id", "波次号"}}.csv(), baseLog, "")
	add("field-three", "两种托盘号另加波次号", sheet{{"托盘号", "pallet id", "波次号"}}.csv(), baseLog, "")
	clinic := sheet{{"院区", "科室", "工单号", "设备类型"}, {sentinel + "A", sentinel + "B", "1", ""}}
	add("sector-clinic", "院区和科室且设备空白", clinic.csv(), baseMed, "")
	clinic[1][3] = "井下泵站"
	add("sector-mixed", "同一行设备改为井下泵站", clinic.csv(), cross, "")
	add("sector-mine", "矿区井筒和三张井下泵站单", mine(drain, group{"井下泵站", 3, light}).csv(), pumpDrain, "")

	section = "设备与附件"
	varied := func(stage string, a, b int) []byte {
		return mine(stage, group{pump, 3, a}, group{truck, 2, b}, group{"采装设备", 2, b}, group{fan, 2, b}, group{"皮带机", 2, b}).csv()
	}
	add("drain-all", "排水复核中三张泵与八张旁类单", varied(drain, light, heavy), mismatch, "")
	add("drain-one", "排水复核仅多一张矿卡单", mine(drain, group{pump, 3, light}, group{truck, 1, heavy}).csv(), mismatch, "")
	add("load-majority", "三张泵少量与八张旁类较多", varied(inspect, light, heavy), pumpStd, partial)
	add("load-mirror", "三张泵较多与八张旁类少量", varied(inspect, heavy, light), pumpStd, partial)
	threeFive := mine(inspect, group{pump, 3, light}, group{truck, 2, heavy})
	add("load-three", "全部少量占 3/5", threeFive.csv(), pumpStd, partial)
	for j := 0; j < 6; j++ {
		threeFive = append(threeFive, slices.Clone(threeFive[2]))
	}
	add("load-duplicate", "重复首张泵单的巡检行六次", threeFive.csv(), pumpStd, partial)
	add("load-four", "全部少量恰好 4/6", mine(inspect, group{pump, 4, light}, group{truck, 2, heavy}).csv(), pumpLight, partial)
	sub := func(n int) []byte {
		return mine(inspect, group{pump, n, light}, group{pump, 2, heavy}, group{truck, 2, light}).csv()
	}
	add("load-min", "全部 3/4 且泵仅 2/3 少量", mine(inspect, group{pump, 2, light}, group{pump, 1, heavy}, group{truck, 1, light}).csv(), pumpStd, partial)
	add("load-share", "全部 5/7 但泵仅 3/5 少量", sub(3), pumpStd, partial)
	add("load-both", "全部 6/8 且泵恰好 4/6 少量", sub(4), pumpLight, partial)
	add("load-same", "三张矿卡和两张风机均少量", mine(inspect, group{truck, 3, light}, group{fan, 2, light}).csv(), truckLight, partial)

	section = "同序拆分"
	add("split-clean", "三张泵少量与三张矿卡较多", mine(inspect, group{pump, 3, light}, group{truck, 3, heavy}).csv(), split, "")
	add("split-empty", "泵工单追加空设备行", overlap(3, pump, ""), split, "")
	add("split-alias", "泵工单追加设备同义词", overlap(3, pump, "排水泵组"), split, "")
	add("split-pump", "三张泵中一张混入未知设备", overlap(3, pump, "污水风阀"), truckStd, partial)
	add("split-car", "三张矿卡中一张混入未知设备", overlap(3, truck, "污水风阀"), pumpStd, partial)
	add("split-stop", "四张泵中一张混入未知设备", overlap(4, pump, "污水风阀"), unclear, "")

	section = "占位编号"
	add("missing-all", "三个不同占位符", markers("—", "N/A", "未填写"), baseMine, missing)
	add("missing-dash", "两张真单另加破折号", markers("1", "2", "—"), baseMine, missing)
	add("missing-na", "两张真单另加 N/A", markers("1", "2", "N/A"), baseMine, missing)
	add("missing-word", "两张真单另加未填写", markers("1", "2", "未填写"), baseMine, missing)
	add("missing-space", "两张真单另加带空格的 n/a", markers("1", "2", " n/a "), baseMine, missing)
	add("missing-blank", "两张真单另加空编号", markers("1", "2", ""), baseMine, missing)
	add("missing-near", "第三张真单编号为 N/A-01", markers("1", "2", "N/A-01"), pumpDrain, "")
	add("missing-enough", "三张真单另加占位符", markers("1", "2", "3", "N/A"), pumpDrain, missing)
	return all
}
