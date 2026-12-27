package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// These exact business labels are specified independently of the encoder.
// They also distinguish routes sharing the same steps and different objects.
var expected = map[string]string{
	"运输": "矿业/矿用运输车/班次交接-运输交接-交接归档/少量附件/通用交接",
	"排水": "矿业/排水泵组/班次交接-设备巡检-排水复核-交接归档/较多附件/通用交接",
	"双班": "矿业/排水泵组/班次交接-设备巡检-排水复核-交接归档/较多附件/两班交接",
	"泵检": "矿业/排水泵组/班次交接-设备巡检-交接归档/较多附件/通用交接",
	"车检": "矿业/矿用运输车/班次交接-设备巡检-交接归档/少量附件/通用交接",
	"仓储": "仓储物流/周转箱组/收货登记-上架核对-拣配复核-装箱复核-发运交接/常规附件/通用交接",
	"制造": "制造业/成型工位/生产领料-首件确认-工序巡检-成品复核-完工交接/较多附件/通用交接",
	"后勤": "医疗设备后勤/转运推车/到库登记-科室领用-保养核对-归还复查-资产归档/少量附件/通用交接",
	"缺档": "矿业/矿用运输车/班次交接-运输交接-交接归档/标准档/通用交接",
}

type trial struct {
	id, condition, mode                  string
	plain, input, config                 string
	base, status, labels, links, quality string
	variant                              int
}

func (t trial) exit() int {
	switch t.status {
	case "review":
		return 3
	case "invalid":
		return 1
	case "usage":
		return 2
	default:
		return 0
	}
}
func (t trial) paired() bool { return t.mode == "mapped" && t.exit() != 1 }
func (t trial) write() bool  { return t.exit() == 0 }

func design(pub, timed fixture) []trial {
	var cases []trial
	positive := func(id, condition string, f fixture, labels string) *trial {
		t := trial{id: id, condition: condition, mode: "mapped", input: f.encoded.text(), plain: f.plain.text(), config: f.config(), labels: labels, status: "initial", links: "0>1:initial", quality: "ok"}
		if len(strings.Fields(labels)) == 2 {
			t.links += " 0>2:initial"
		}
		cases = append(cases, t)
		return &cases[len(cases)-1]
	}
	cross := func(id, condition string, f fixture, labels, base, status, links, quality string) *trial {
		t := positive(id, condition, f, labels)
		t.base, t.status, t.links, t.quality = base, status, links, quality
		return t
	}
	bad := func(id, condition string, f fixture) *trial {
		cases = append(cases, trial{id: id, condition: condition, mode: "mapped", status: "invalid", input: f.encoded.text(), config: f.config()})
		return &cases[len(cases)-1]
	}

	one := full(orders(transport))
	pump, truck := drain, transport
	pump.stages = []string{"班次交接", "设备巡检", "交接归档"}
	truck.stages = slices.Clone(pump.stages)
	early := drain
	early.shift = "早班"
	six := full(orders(early, drain))
	warehouse := full(orders(stock))

	positive("A01", "公开矿卡表，两个分区使用同一编号", pub, "运输")
	reordered := pub.alter(func(f *fixture) {
		for _, r := range f.encoded {
			slices.Reverse(r)
		}
		slices.Reverse(f.encoded[1:])
	})
	t := positive("A02", "反转列和行，CSV 使用 BOM 与 CRLF", reordered, "运输")
	t.input = "\ufeff" + strings.ReplaceAll(t.input, "\n", "\r\n")
	positive("A03", "只替换制造列名，省略编码表", coded(orders(assembly)), "制造")
	positive("A04", "只映射仓储动作，发运时填班次", coded(orders(stock), "环节"), "仓储")
	positive("A05", "矿业排水和运输两条路径", full(orders(drain, transport)), "排水 运输")
	positive("A06", "矿业同序巡检按附件档拆组", full(orders(pump, truck)), "泵检 车检")
	positive("A07", "仓储物流四类自有码", warehouse, "仓储")
	positive("A08", "制造业四类自有码", full(orders(assembly)), "制造")
	positive("A09", "医疗设备后勤四类自有码", full(orders(health)), "后勤")
	positive("A10", "跨日时区与三单闭合", timed, "运输")
	ids := one.alter(func(f *fixture) {
		for i, r := range f.encoded[1:] {
			r[f.pos("工单号")] = []string{"0", "001", "1"}[i/3]
		}
	})
	positive("A11", "全局编号 0、001、1 分别有效", ids, "运输")
	positive("A12", "内置简称保留原意", pub.alter(func(f *fixture) {
		f.recode("设备类型", "H7", "矿卡")
		f.recode("环节", "B32", "车辆交接")
	}), "运输")
	positive("A13", "两个局部码同指运输交接", pub.alter(func(f *fixture) {
		f.plan.Codes["环节"]["MC-ALT"] = "运输交接"
		for _, r := range f.encoded[1:] {
			if r[f.pos("环节")] == "B32" {
				r[f.pos("环节")] = "MC-ALT"
				break
			}
		}
	}), "运输")
	positive("A14", "标准列和角色同名，值仍用本地码", one.alter(func(f *fixture) {
		for _, name := range f.plain[0] {
			f.rename(name, name)
		}
	}), "运输")
	limit := "X" + strings.Repeat("测", 42) + "X"
	positive("A15", "源列名和动作码各 128 字节", pub.alter(func(f *fixture) {
		f.rename("环节", limit)
		f.recode("环节", "B32", "Q"+limit[1:])
	}), "运输")
	many := func(n int) fixture {
		return pub.alter(func(f *fixture) {
			count := 0
			for _, m := range f.plan.Codes {
				count += len(m)
			}
			for i := count; i < n; i++ {
				f.plan.Codes["设备类型"]["MC-UNUSED-"+strconv.Itoa(i)] = "矿用运输车"
			}
		})
	}
	positive("A16", "四组编码合计 256 项，含未使用别名", many(256), "运输")
	positive("A17", "六张泵单，早班夜班各三张", six, "双班")

	cross("B01", "换码表和时区，保留三张运输单", timed, "运输", "A01", "same", "1>1:same", "ok")
	cross("B02", "同一运输批次仅换合成变体", pub, "运输", "A01", "variant", "1>1:variant", "ok").variant = 2
	cross("B03", "双线缩为运输，旧 02 对应新 01", one, "运输", "A05", "review", "1>0:missing 2>1:changed", "ok")
	cross("B04", "制造业换为医疗设备后勤", full(orders(health)), "后勤", "A08", "review", "1>0:missing 0>1:added", "ok")
	cross("B05", "两单无附件，仍有 4/6 支持较多档", six.alter(func(f *fixture) {
		for i := 1; i <= 8; i++ {
			f.encoded[i][f.pos("附件数")] = ""
			f.plain[i][5] = ""
		}
	}), "双班", "A17", "review", "1>1:same", "load")
	cross("B06", "一张运输单全程缺班次", one.alter(func(f *fixture) {
		for i := 1; i <= 3; i++ {
			f.encoded[i][f.pos("班次")] = ""
			f.plain[i][6] = ""
		}
	}), "运输", "A01", "review", "1>1:same", "shift")
	cross("B07", "省略两个可选列，首批须复核", one.alter(func(f *fixture) {
		f.omit("附件数")
		f.omit("班次")
	}), "缺档", "", "review", "0>1:initial", "both")
	cross("B08", "原表不动，自有早班码改指夜班", six.alter(func(f *fixture) {
		key := f.source("班次", "早班")
		f.plan.Codes["班次"][key] = "夜班"
		for _, r := range f.plain[1:] {
			if r[6] == "早班" {
				r[6] = "夜班"
			}
		}
	}), "排水", "A17", "review", "1>1:changed", "ok")

	t = bad("C01", "普通入口不能携带映射文件", pub)
	t.mode, t.status = "misuse", "usage"
	t = bad("C02", "非标准闭单列缺少映射文件", pub)
	t.mode, t.config = "strict", ""
	bad("C03", "不支持的映射版本", pub.alter(func(f *fixture) { f.plan.Schema = "ouroboros-mapping-v2" }))
	bad("C04", "全局范围却保留分区列", pub.alter(func(f *fixture) { f.plan.Scope = "global" }))
	bad("C05", "声明分区范围却没有分区列", one.alter(func(f *fixture) { f.plan.Scope = "partitioned" }))
	bad("C06", "CSV 多出未声明的站点列", pub.alter(func(f *fixture) {
		for i, r := range f.encoded {
			v := "MC-SITE-1"
			if i == 0 {
				v = "来源站点"
			}
			f.encoded[i] = append(r, v)
		}
	}))
	bad("C07", "已声明的班次列不在 CSV 中", pub.alter(func(f *fixture) {
		for i, r := range f.encoded {
			f.encoded[i] = r[:len(r)-1]
		}
	}))
	bad("C08", "序号和附件数指向同一列", pub.alter(func(f *fixture) { f.plan.Columns["附件数"] = f.plan.Columns["事件序号"] }))
	bad("C09", "将标准工单号列解释为动作码", pub.alter(func(f *fixture) { f.rename("环节", "工单号") }))
	bad("C10", "给工单号配置值替换表", coded(orders(transport), "环节").alter(func(f *fixture) {
		f.plan.Codes["工单号"] = map[string]string{"MC-REF-001": "矿业"}
	}))
	bad("C11", "动作有未知码", pub.alter(func(f *fixture) { f.encoded[1][f.pos("环节")] = "MC-UNKNOWN" }))
	bad("C12", "已配置动作编码但混入表外标准词", pub.alter(func(f *fixture) {
		f.encoded[1][f.pos("环节")] = "交接归档"
	}))
	bad("C13", "设备映射目标使用简称", pub.alter(func(f *fixture) { f.plan.Codes["设备类型"]["H7"] = "矿卡" }))
	bad("C14", "把矿业原词改为仓储物流", warehouse.alter(func(f *fixture) { f.recode("行业", f.source("行业", "仓储物流"), "矿业") }))
	bad("C15", "把内置排水泵组改为运输车", pub.alter(func(f *fixture) { f.recode("设备类型", "H7", "排水泵组") }))
	bad("C16", "把内置设备巡检改为运输交接", pub.alter(func(f *fixture) { f.recode("环节", "B32", "设备巡检") }))
	bad("C17", "把明确夜班改为早班", pub.alter(func(f *fixture) { f.recode("班次", "D", "夜班") }))
	bad("C18", "码表内合法的排水泵组不适用运输交接", pub.alter(func(f *fixture) {
		f.plan.Codes["设备类型"]["H7"] = "排水泵组"
	}))
	bad("C19", "行业码改为另一个行业，与设备不符", pub.alter(func(f *fixture) {
		f.plan.Codes["行业"]["K1"] = "医疗设备后勤"
	}))

	// Added after the 61-condition matrix: the shared adapter recognizes
	// sector clues beyond the narrow intake catalog, in cells and headers.
	bad("C20", "把矿业强线索井下泵站改为仓储周转箱", warehouse.alter(func(f *fixture) {
		f.recode("设备类型", f.source("设备类型", "周转箱组"), "井下泵站")
	}))
	bad("C21", "矿业输入的设备列带医疗设备类型表头", pub.alter(func(f *fixture) {
		f.rename("设备类型", "医疗设备类型")
	}))

	bad("D01", "仅首行有行业码", one.alter(func(f *fixture) {
		for _, r := range f.encoded[2:] {
			r[f.pos("行业")] = ""
		}
	}))
	bad("D02", "一行分区为空", pub.alter(func(f *fixture) { f.encoded[1][f.pos("工单分区")] = "" }))
	nanID := one.alter(func(f *fixture) {
		for i := 1; i <= 3; i++ {
			f.encoded[i][f.pos("工单号")] = "NaN"
			f.plain[i][1] = "NaN"
		}
	})
	nanPartition := pub.alter(func(f *fixture) {
		for i, r := range f.encoded {
			if r[1] == "甲" {
				r[1] = "nAn"
				f.plain[i][1] = "nAn"
			}
		}
	})
	bad("D03", "整张单用 NaN 代替工单号", nanID)
	bad("D04", "整组用 nAn 代替编号分区", nanPartition)
	t = bad("D05", "标准闭单入口也拒绝 NaN 工单号", nanID)
	t.mode, t.input, t.config = "strict", nanID.plain.text(), ""
	t = bad("D06", "标准闭单入口也拒绝 nAn 分区", nanPartition)
	t.mode, t.input, t.config = "strict", nanPartition.plain.text(), ""
	bad("D07", "去掉 001 的前导零后与 1 重号", ids.alter(func(f *fixture) {
		for _, r := range f.encoded[1:] {
			if r[1] == "001" {
				r[1] = "1"
			}
		}
	}))
	bad("D08", "把空值词 NaN 声明为设备码", pub.alter(func(f *fixture) { f.recode("设备类型", "H7", "NaN") }))
	bad("D09", "把空值词 None 声明为班次码", pub.alter(func(f *fixture) { f.recode("班次", "D", "None") }))
	ordinary := nanID.plain.copy()
	ordinary[0][4] = "序号"
	for j, r := range ordinary[1:] {
		r[4] = strconv.Itoa(j%3 + 1)
	}
	cases = append(cases, trial{id: "D10", condition: "普通 CSV 仍把 NaN 作为普通编号", mode: "ordinary", input: ordinary.text(), status: "initial", labels: "运输", links: "0>1:initial", quality: "-"})

	bad("E01", "源列名超过 128 字节", pub.alter(func(f *fixture) { f.rename("环节", limit+"X") }))
	bad("E02", "源动作码超过 128 字节", pub.alter(func(f *fixture) { f.recode("环节", "B32", limit+"X") }))
	bad("E03", "源列名末尾有空白", pub.alter(func(f *fixture) { f.rename("环节", "动作码 ") }))
	bad("E04", "源动作码开头有空白", pub.alter(func(f *fixture) { f.recode("环节", "B32", " B32") }))
	t = bad("E05", "JSON 码表带 BOM", pub)
	t.config = "\ufeff" + t.config
	bad("E06", "四组编码合计 257 项", many(257))
	t = bad("E07", "合法 JSON 总量超过 64 KiB", pub)
	t.config += strings.Repeat(" ", (64<<10)+1-len(t.config))
	return cases
}

func (t trial) check() error {
	if t.input == "" || t.paired() && t.plain == "" || t.mode == "mapped" && t.config == "" {
		return fmt.Errorf("%s: incomplete inputs", t.id)
	}
	for _, want := range strings.Fields(t.labels) {
		if expected[want] == "" {
			return fmt.Errorf("%s: missing business label", t.id)
		}
	}
	return nil
}
