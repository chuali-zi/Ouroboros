// Package adapt turns a small local sample into a synthetic workflow. Only
// catalog indices and a few coarse categories pass from extraction to rendering.
package adapt

import "strings"

// These strings are maintained with the code. Matching accepts only complete
// field names or complete enum values. No substring extraction or free-text
// substitution is permitted, even for a recognized column.
type asset struct{ label, aliases string }
type stage struct{ label, aliases, station, docket, evidence string }
type domain struct {
	code, label, aliases, title, site string
	anchors                           []string // independent evidence families, not counts of columns
	defaults                          [2]string
	assets                            []asset
	steps                             []stage // first and last are the entry and exit
	standard                          []uint8 // one-based catalog indices
}

var library = [...]domain{
	{
		code: "mining", label: "矿业", aliases: "采矿|采矿业|矿山|煤矿|煤炭开采|金属矿山|mining industry",
		title: "矿区设备巡检台", site: "生产区 · 矿山交接室",
		anchors: []string{
			"矿区|矿区编号|矿山|矿山名称|矿井|矿井编号|井区|采区|采场|mine site|mine id|mine area|mine section|open pit",
			"井筒|工作面|采掘工作面|井口|井下区域|巷道|采场台阶|采掘面|mine face|mine shaft|mine level|haul bench",
			"矿用设备|矿用设备类型|矿机类型|采掘设备|矿山设备|矿车类型|mining equipment|mine equipment type",
			"矿山巡检单号|入井班次|井下班次|矿班|矿山工单号|采掘班次|mine shift|mine work order|mine inspection id",
		},
		defaults: [2]string{"采区巡检设备", "矿区作业设备"},
		assets: []asset{
			{"排水泵组", "排水泵|井下泵站|矿用排水泵|井下排水泵|主排水泵|mine pump|drainage pump"},
			{"通风机组", "通风机|主通风机|矿用通风机|井下通风机|风机|ventilation fan|mine fan"},
			{"矿用运输车", "矿卡|矿用卡车|矿用自卸车|矿山运输车|自卸矿车|haul truck|mine truck"},
			{"矿石输送线", "皮带机|带式输送机|矿用皮带机|矿用输送机|矿石输送机|belt conveyor"},
			{"破碎设备", "破碎机|颚式破碎机|crusher"},
			{"提升设备", "矿井提升机|提升机|矿井提升设备|mine hoist"},
			{"采装设备", "电铲|采矿挖掘机|液压铲|挖掘机|mining shovel"},
		},
		steps: []stage{
			{"班次交接", "交接班|接班|班次登记|交班登记|交接登记|班前交接|shift handover", "交班岗", "交班清单", "当班设备目录"},
			{"设备巡检", "巡检|巡检登记|班前巡检|设备点检|设备检查|inspection", "巡检岗", "设备巡检记录", "当班点检表"},
			{"通风复核", "通风巡检|通风检查|通风记录|ventilation review", "通风记录岗", "通风巡检单", "机组交接联"},
			{"排水复核", "排水巡检|排水检查|泵房巡检|排水核验|drainage review", "泵房记录岗", "泵房巡检单", "排水值班记录"},
			{"采装复核", "采装交接|装车核对|采装巡检|loading review", "采装记录岗", "采装登记单", "装车批次联"},
			{"运输交接", "运输复核|车辆交接|运输登记|矿卡交接|haulage handover", "运输记录岗", "运输交接联", "当班派车记录"},
			{"检修复查", "检修|检修复核|维修复核|检修确认|maintenance review", "检修复核岗", "检修工单", "检修签认联"},
			{"交接归档", "归档|闭环归档|班后归档|巡检归档|archive", "矿区档案岗", "班次归档目录", "设备交接签注"},
		}, standard: []uint8{1, 2, 7, 8},
	},
	{
		code: "logistics", label: "仓储物流", aliases: "物流|仓储|物流仓储|仓储业|warehouse|warehousing",
		title: "仓储交接台", site: "作业一区 · 仓配中心",
		anchors: []string{
			"仓库|仓库编号|仓储区域|库区|仓号|warehouse|warehouse id",
			"库位|库位号|货架位|货架号|仓位|bin location|storage bin",
			"入库单号|运单号|出库单号|拣货单号|托盘号|pallet id|picking id|shipment id|waybill",
			"波次号|拣货波次|拣选波次|picking wave",
		},
		defaults: [2]string{"仓配周转箱", "收发托盘"},
		assets: []asset{
			{"整托货位", "托盘|空托盘|整托|pallet"},
			{"零拣货架", "货架|零拣架|picking rack"},
			{"周转箱组", "周转箱|物流箱|tote"},
			{"分拣设备", "分拣机|分拣线|sorter"},
		},
		steps: []stage{
			{"收货登记", "收货|到货验收|到货登记|入库|receiving", "收货岗", "到货清单", "入库交接联"},
			{"上架核对", "上架|上架复核|putaway", "上架岗", "上架任务单", "货位索引"},
			{"拣配复核", "拣选|拣货|拣货复核|picking", "拣配岗", "拣配波次单", "拣选记录"},
			{"装箱复核", "打包|包装|装箱|packing", "装箱岗", "装箱清单", "封箱签注"},
			{"发运交接", "发货|发运|出库|归档|dispatch", "发运岗", "发运交接单", "出库签收联"},
		}, standard: []uint8{1, 2, 3, 5},
	},
	{
		code: "manufacturing", label: "制造业", aliases: "制造|工业制造|生产制造|机械制造|factory",
		title: "生产工序复核台", site: "制造一区 · 工序交接室",
		anchors: []string{
			"车间|生产车间|车间编号|workshop id|factory floor",
			"产线|生产线|产线号|产线编号|production line|line id",
			"制令单号|生产工单号|生产批次|工序号|production order|production lot",
			"机台|机台类型|机台号|工装编号|machine station|tooling id",
		},
		defaults: [2]string{"加工机组", "装配工位"},
		assets: []asset{
			{"冲压工位", "冲床|冲压机|press"},
			{"机加工组", "数控车床|车床|加工中心|cnc lathe"},
			{"成型工位", "注塑机|注塑设备|injection molding machine"},
			{"装配单元", "装配台|装配线|assembly cell"},
		},
		steps: []stage{
			{"生产领料", "领料|投料登记|material issue", "备料岗", "生产领料单", "用料批次联"},
			{"首件确认", "首检|首件检验|first article", "首检岗", "首件检验单", "工序确认联"},
			{"工序巡检", "巡检|过程检查|过程检验|process review", "巡检岗", "工序检查单", "当班生产记录"},
			{"成品复核", "终检|完工检验|final check", "成品岗", "成品检验单", "完工清单"},
			{"完工交接", "归档|完工|交接|handover", "交接岗", "生产交接单", "工单归档目录"},
		}, standard: []uint8{1, 2, 3, 5},
	},
	{
		code: "medical", label: "医疗设备后勤", aliases: "医疗|医疗设备|医疗卫生|医院后勤|医院|healthcare|medical equipment",
		title: "院内设备交接台", site: "后勤区 · 设备管理室",
		anchors: []string{
			"院区|院区编号|院内区域|hospital campus|hospital site",
			"科室|使用科室|设备科|器械科|hospital department",
			"医学装备|医疗设备类型|医疗器械类型|医学装备编号|medical equipment type|medical asset",
			"设备科工单号|器械领用单号|院内资产编号|hospital asset id",
		},
		defaults: [2]string{"后勤转运设备", "院内设备柜"},
		assets: []asset{
			{"转运推车", "转运车|推车|transport cart"},
			{"器材储存柜", "器材柜|器械柜|equipment cabinet"},
			{"设备周转箱", "器材周转箱|器械箱|equipment case"},
			{"设备标签机", "标签打印机|标签机|label printer"},
		},
		steps: []stage{
			{"到库登记", "收件|入库|入库登记|receipt", "收件岗", "设备登记单", "资产接收联"},
			{"科室领用", "领用|调拨|checkout", "领用岗", "科室领用单", "设备移交联"},
			{"保养核对", "保养|保养记录|service review", "设备保养岗", "保养交接单", "维护签注"},
			{"归还复查", "归还|退库|return", "归还岗", "设备归还单", "配件目录"},
			{"资产归档", "归档|archive", "后勤档案岗", "设备流转记录", "资产归档联"},
		}, standard: []uint8{1, 2, 4, 5},
	},
}

func normalized(s string) string {
	// Delimiters vary across exports. Never remove arbitrary characters or
	// digits to turn a site-specific value into a recognized term.
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '_', '-', '　':
			return -1
		}
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, strings.TrimSpace(s))
}
