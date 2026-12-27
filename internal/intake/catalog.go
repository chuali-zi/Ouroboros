package intake

import "strings"

// The format has a deliberately small vocabulary. Each first spelling is
// the exact catalog label. The other spellings are selected example inputs.
// Closure and repetitions are checked on canonical steps even for a single
// rare order that the batch adapter would omit. Mappings resolve to the first spelling.
type sector struct {
	name            string
	objects, stages []string
}

var sectors = [...]sector{
	{
		"矿业",
		[]string{"排水泵组|井下排水泵|主排水泵|排水泵", "通风机组|通风机", "矿用运输车|矿卡|矿用自卸车", "矿石输送线|皮带机", "破碎设备", "提升设备", "采装设备"},
		[]string{"班次交接|交接班|接班", "设备巡检|巡检", "通风复核", "排水复核|排水巡检|泵房巡检", "采装复核", "运输交接|车辆交接", "检修复查|检修确认", "交接归档|班后归档|归档"},
	},
	{
		"仓储物流|仓储|物流",
		[]string{"整托货位|托盘", "零拣货架", "周转箱组|周转箱", "分拣设备"},
		[]string{"收货登记|收货|到货登记", "上架核对|上架", "拣配复核|拣货", "装箱复核|装箱", "发运交接|发运|归档"},
	},
	{
		"制造业|制造",
		[]string{"冲压工位|冲床", "机加工组", "成型工位|注塑机", "装配单元"},
		[]string{"生产领料|领料", "首件确认|首检", "工序巡检|过程检验", "成品复核|终检", "完工交接|完工|归档"},
	},
	{
		"医疗设备后勤|医疗",
		[]string{"转运推车|转运车", "器材储存柜", "设备周转箱", "设备标签机"},
		[]string{"到库登记|入库登记", "科室领用|领用", "保养核对|保养", "归还复查|归还", "资产归档|归档"},
	},
}

func label(group string) string {
	name, _, _ := strings.Cut(group, "|")
	return name
}

func matches(group, value string) bool {
	for group != "" {
		var token string
		token, group, _ = strings.Cut(group, "|")
		if token == value {
			return true
		}
	}
	return false
}

func industry(value string) *sector {
	for i := range sectors {
		if matches(sectors[i].name, value) {
			return &sectors[i]
		}
	}
	return nil
}

func canonical(groups []string, value string) string {
	for _, group := range groups {
		if matches(group, value) {
			return label(group)
		}
	}
	return ""
}

// A rare path below the adapter's support threshold is not rendered. Still
// reject a contradiction in these dedicated steps before discarding evidence.
func compatible(stage, object string) bool {
	switch stage {
	case "排水复核":
		return object == "排水泵组"
	case "通风复核":
		return object == "通风机组"
	case "采装复核":
		return object == "采装设备" || object == "矿用运输车"
	case "运输交接":
		return object == "矿用运输车" || object == "矿石输送线" || object == "采装设备"
	}
	return true
}
