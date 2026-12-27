package adapt

import "strings"

type field uint8

const (
	unused field = iota
	industry
	reference
	equipment
	phase
	sequence
	attachments
	shift
	partition
	fieldCount
)

// A role tells the reader what a column does. A reference kind tells it
// whether two different names can safely identify the same case. JSON
// objects may use a different header on each row. Only true aliases share
// a kind. An explicit partition or a new unique code disambiguates overlaps.
var references = []string{
	"工单|工单号|工单编号|work order|work order id",
	"交接单号",
	"巡检单号|inspection id",
	"单据号",
	"流程编号|process id",
	"任务编号|job id",
	"业务单号|order id",
	"ticket id",
	"case id",
	"矿山巡检单号|mine inspection id",
	"矿山工单号|mine work order",
	"入库单号",
	"出库单号",
	"production order|生产工单号",
	"设备科工单号",
	"器械领用单号",
}

var names = [fieldCount]string{
	partition:   "工单分区|工单号分区|编号分区|工单编号域|case partition|order partition|ticket namespace|case namespace",
	industry:    "行业|行业类型|所属行业|业务领域|industry|sector",
	reference:   strings.Join(references, "|"),
	equipment:   "设备|设备名称|设备类型|设备类别|资产类型|物料类型|货品类型|对象类型|载具类型|机台类型|矿用设备|矿用设备类型|采掘设备|矿机类型|矿山设备|矿车类型|医疗设备类型|医疗器械类型|asset|asset type|equipment|equipment type|machine type|item type|mining equipment|mine equipment type|medical equipment type",
	phase:       "环节|阶段|流程环节|环节名称|操作环节|流程节点|工序|工序名称|步骤名称|工单环节|stage|phase|activity|step name|event|event name",
	sequence:    "顺序|序号|步骤|步骤号|环节序号|流程顺序|事件顺序|环节顺序|ordinal|step|step no|sequence|event order|position",
	attachments: "附件数|附件数量|附件份数|单据份数|单据数量|材料份数|attachment count|attachments|document count",
	shift:       "班别|班次|工作班次|矿班|入井班次|井下班次|采掘班次|mine shift|shift|shift type",
}

type anchor struct {
	sector uint8
	family uint8
}
type dictionary struct {
	fields  map[string]field
	kinds   map[string]uint8
	sector  map[string]uint8
	anchors map[string]anchor
	assets  [len(library)]map[string]uint8
	steps   [len(library)]map[string]uint8
	shifts  map[string]uint8
}

func register[T comparable](m map[string]T, synonyms string, value T) {
	for _, item := range strings.Split(synonyms, "|") {
		n := normalized(item)
		if was, ok := m[n]; n == "" || (ok && was != value) {
			panic("ambiguous built-in catalog")
		}
		m[n] = value
	}
}

func indexLibrary() dictionary {
	d := dictionary{fields: map[string]field{}, anchors: map[string]anchor{}, sector: map[string]uint8{}, shifts: map[string]uint8{}}
	d.kinds = make(map[string]uint8)
	for i, group := range references {
		register(d.kinds, group, uint8(i+1))
	}
	for i, s := range names {
		if i > 0 {
			register(d.fields, s, field(i))
		}
	}
	for i, s := range []string{"早班|早|白班|日班|morning|day", "中班|午班|中|afternoon", "夜班|晚班|晚|夜|evening|night"} {
		register(d.shifts, s, uint8(i+1))
	}
	for i, p := range library {
		sector := uint8(i + 1)
		register(d.sector, p.code+"|"+p.label+"|"+p.aliases, sector)
		for j, s := range p.anchors {
			register(d.anchors, s, anchor{sector, uint8(1 << j)})
		}
		d.assets[i] = map[string]uint8{}
		for j, a := range p.assets {
			register(d.assets[i], a.label+"|"+a.aliases, uint8(j+1))
		}
		d.steps[i] = map[string]uint8{}
		for j, t := range p.steps {
			register(d.steps[i], t.label+"|"+t.aliases, uint8(j+1))
		}
	}
	return d
}

// These full category values are specific enough to reject a conflicting
// sector. They never by themselves unlock automatic generation for one row.
// Generic items (vehicles, pumps, racks, cabinets) are deliberately absent.
var strong = func() map[string]uint8 {
	m := map[string]uint8{}
	for i, s := range []string{
		"矿卡|矿用运输车|矿用卡车|矿用自卸车|矿山运输车|矿用皮带机|矿用输送机|井下泵站|井下排水泵|矿用排水泵|矿用通风机|矿井提升机|井下通风机|mine pump|mine fan|mine truck|mine hoist|矿卡交接|采装交接|矿石输送线|矿石输送机|自卸矿车|矿井提升设备|采矿挖掘机|mining shovel|haul truck|haulage handover",
		"拣货复核|拣配复核|上架复核|拣配波次单|零拣货架|picking rack|putaway",
		"首件检验|首件确认|生产领料|首检|注塑机|注塑设备|数控车床|cnc lathe|first article|injection molding machine",
		"科室领用|器械领用|医疗设备|医疗器械|医用设备|院内设备柜|医学装备|medical equipment",
	} {
		register(m, s, uint8(i+1))
	}
	return m
}()

var index = indexLibrary()
