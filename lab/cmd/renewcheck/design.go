package main

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// A raw fixture is used only if it is one of these exact public samples.
// Normalizing CRLF keeps a Windows checkout equivalent to the LF original.
var pins = map[string]string{
	"adapt/mine-branches.csv":  "4667afa6cef8f4cf37de7e6ab2f38e635574e835ccc53abcb8304debd58e6e29",
	"adapt/mine-loads.csv":     "737e3ce140ed8bee001907b4de93f4f4725b666d9cad449bbe5c97eae67685a0",
	"adapt/warehouse.csv":      "b40126c4e8d19b15dd7186738f0ba88a718a53961e2991fc3b469ca25e6b06da",
	"intake/mine-sequence.csv": "205c9fde084fb1695d5c4e3c769a00b343fc615855fffdfbb810560b80ec31ae",
	"intake/mine-time.csv":     "83189f15518da07b1cedb08c5eb02dbc6173130f49818f26d5e1302b65665e7f",
}

func fixtures(root string) (map[string]string, error) {
	f := map[string]string{}
	for name, pin := range pins {
		b, e := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if e != nil {
			return nil, e
		}
		raw := strings.ReplaceAll(string(b), "\r\n", "\n")
		if sha(raw) != pin {
			return nil, fmt.Errorf("unexpected public fixture %s", name)
		}
		f[name] = raw
	}
	return f, nil
}

// Descriptions are expectations supplied by the experiment, independent of
// both executables. The short names here refer to full, ordered routes.
const (
	pump     = "排水泵组/排水/较多附件/两班交接"
	truck    = "矿用运输车/运输/少量附件/通用交接"
	regular  = "排水泵组/排水/常规附件/两班交接"
	standard = "排水泵组/排水/标准档/两班交接"
)

var routes = map[string]string{
	"矿业/班次交接/设备巡检/排水复核/交接归档":        "排水",
	"矿业/班次交接/运输交接/交接归档":             "运输",
	"矿业/班次交接/设备巡检/交接归档":             "巡检",
	"矿业/班次交接/设备巡检/检修复查/交接归档":        "基础",
	"仓储物流/收货登记/上架核对/拣配复核/装箱复核/发运交接": "仓储",
}

type sample struct {
	input, reference string // raw renew input and independent dense adapt control
	events           bool
	want             []string
}

// All text and field positions below are fixed by the pinned samples.
func edited(input string, reverse bool, edit func([]string) bool) string {
	rows, err := csv.NewReader(strings.NewReader(input)).ReadAll()
	if err != nil {
		panic("invalid embedded test fixture")
	}
	if reverse {
		slices.Reverse(rows[1:])
	}
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	w.Write(rows[0])
	for _, row := range rows[1:] {
		if edit(row) {
			w.Write(row)
		}
	}
	w.Flush()
	return b.String()
}

// The time control uses no time parser. Its expected three orders and step
// sequence are specified from the published business description.
func truckReference() string {
	var b strings.Builder
	b.WriteString("行业,工单号,设备类型,环节,序号,附件数,班次\n")
	for i := 1; i <= 3; i++ {
		for j, step := range []string{"班次交接", "运输交接", "交接归档"} {
			fmt.Fprintf(&b, "矿业,CONTROL-%d,矿用运输车,%s,%d,3,早班\n", i, step, j+1)
		}
	}
	return b.String()
}

// Six closed orders, one device class. Variations alter evidence only.
// The test knows the true stage order before generating either CSV.
func pumps(mode string, sparse bool) string {
	header := "序号"
	if sparse {
		header = "事件序号"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "行业,工单号,设备类型,环节,%s,附件数,班次\n", header)
	for i := 1; i <= 6; i++ {
		for j, step := range []string{"班次交接", "设备巡检", "排水复核", "交接归档"} {
			load, shift := "18", "早班"
			if i > 3 {
				shift = "夜班"
			}
			switch mode {
			case "margin":
				if i <= 2 {
					load = ""
				}
			case "below":
				if i <= 3 {
					load = ""
				}
			case "regular":
				load = "8"
			case "empty":
				load = ""
			case "mixed-load":
				if i == 1 && j == 0 {
					load = "1"
				}
			case "mixed-shift":
				if i == 1 && j == 0 {
					shift = "夜班"
				}
			case "no-shift":
				if i == 1 {
					shift = ""
				}
			}
			n := j + 1
			if sparse {
				n *= 100000
			}
			fmt.Fprintf(&b, "矿业,CANARY-%03d,排水泵组,%s,%d,%s,%s\n", i, step, n, load, shift)
		}
	}
	return b.String()
}

func samples(f map[string]string) map[string]sample {
	book := map[string]sample{}
	add := func(name, raw string, want ...string) { book[name] = sample{raw, raw, false, want} }
	invalid := func(name, raw string, events bool) { book[name] = sample{input: raw, events: events} }
	both := f["adapt/mine-branches.csv"]
	add("both", both, pump, truck)
	add("rekey", edited(both, true, func(r []string) bool { r[2] = "CANARY-" + r[2]; return true }), pump, truck)
	add("within", edited(both, false, func(r []string) bool {
		if r[6] == "18" {
			r[6] = "40"
		} else {
			r[6] = "0"
		}
		return true
	}), pump, truck)
	add("lower", strings.ReplaceAll(both, ",18,", ",8,"), regular, truck)
	for _, x := range []struct {
		name string
		p, t int
		want []string
	}{
		{"one-pump", 1, 3, []string{truck}},
		{"no-pumps", 0, 3, []string{truck}},
		{"two-trucks", 6, 2, []string{pump}},
		{"weak", 2, 3, []string{"矿用运输车/基础/标准档/通用交接"}},
	} {
		raw := edited(both, false, func(r []string) bool {
			n, _ := strconv.Atoi(strings.TrimPrefix(r[2], "SYNTHETIC-"))
			return n < x.p || n >= 6 && n < 6+x.t
		})
		add(x.name, raw, x.want...)
	}
	loads := f["adapt/mine-loads.csv"]
	add("split", loads, "排水泵组/巡检/较多附件/通用交接", "矿用运输车/巡检/少量附件/通用交接")
	add("swap", edited(loads, false, func(r []string) bool {
		if r[6] == "18" {
			r[6] = "2"
		} else {
			r[6] = "18"
		}
		return true
	}),
		"排水泵组/巡检/少量附件/通用交接", "矿用运输车/巡检/较多附件/通用交接")
	add("merge", strings.ReplaceAll(loads, ",18,", ",2,"), "排水泵组+矿用运输车/巡检/少量附件/两班交接")
	add("warehouse", f["adapt/warehouse.csv"], "整托货位+周转箱组/仓储/常规附件/两班交接")
	invalid("mixed", strings.Replace(both, "井下排水泵", "医疗设备", 1), false)
	sequence, times := f["intake/mine-sequence.csv"], f["intake/mine-time.csv"]
	for name, raw := range map[string]string{"sequence": sequence, "time": times} {
		book[name] = sample{raw, truckReference(), true, []string{truck}}
	}
	invalid("tied", strings.Replace(times, "00:02:00Z", "00:01:00Z", 1), true)
	invalid("mixed-event", strings.Replace(times, "矿用运输车", "转运推车", 1), true)
	invalid("partial", strings.Replace(sequence, ",甲,", ",,", 1), true)
	invalid("repeat", sequence+"矿业,甲,DEMO-01,矿卡,车辆交接,250,,\n", true)
	invalid("open", edited(sequence, false, func(r []string) bool { return r[1] != "甲" || r[4] != "交接归档" }), true)
	for mode, label := range map[string]string{"full": pump, "margin": pump, "below": standard, "regular": regular, "empty": standard, "mixed-load": pump, "mixed-shift": pump, "no-shift": "排水泵组/排水/较多附件/通用交接"} {
		book[mode] = sample{pumps(mode, true), pumps(mode, false), true, []string{label}}
	}
	add("ordinary-margin", pumps("margin", false), pump)
	add("ordinary-empty", pumps("empty", false), standard)
	return book
}

// For matched pairs the suffix states which files should differ, even when
// the candidate must be withheld. R is review only and SR means both files.
type trial struct {
	id, condition, old, next, mode, status, links, quality, evidence string
}

func design() []trial {
	const (
		stable  = "1>1:same/= 2>2:same/="
		down    = "1>0:missing 2>1:changed/R"
		up      = "1>2:changed/R 0>1:added"
		replace = "1>0:missing 2>0:missing 0>1:added"
	)
	return []trial{
		{"A01", "首次准备同矿双线", "", "both", "", "initial", "0>1:initial 0>2:initial", "-", ""},
		{"A02", "相同批次仅预览", "both", "both", "preview", "same", stable, "-", ""},
		{"A03", "全部换号并倒转行序", "both", "rekey", "", "same", stable, "-", ""},
		{"A04", "泵 18 改 40，矿卡 3 改 0", "both", "within", "", "same", stable, "-", ""},
		{"A05", "沿用旧变体 7", "both", "both", "inherit", "same", stable, "-", ""},
		{"A06", "仅换成变体 2", "both", "both", "variant", "variant", "1>1:variant/SR 2>2:variant/SR", "-", "仅更换合成变体"},
		{"A07", "换变体同时下调泵档", "both", "lower", "variant", "review", "1>1:changed/SR 2>2:variant/SR", "-", "附件档+仅更换合成变体"},

		{"B01", "仅剩一张泵单，新 01 是矿卡", "both", "one-pump", "", "review", down, "-", "序号变动+覆盖或依据"},
		{"B02", "完全没有泵单，新 01 是矿卡", "both", "no-pumps", "", "review", down, "-", "序号变动+流程数量"},
		{"B03", "从少数泵单的旧批恢复双线", "one-pump", "both", "", "review", up, "-", "旧批次存在+序号变动"},
		{"B04", "从仅运输的旧批新增排水", "no-pumps", "both", "", "review", up, "-", "序号变动+新流程"},
		{"B05", "矿卡降为两单，排水场景未变", "both", "two-trucks", "", "review", "1>1:changed/R 2>0:missing", "-", "覆盖或依据+复核报告有变化"},
		{"B06", "三张矿卡只覆盖五单中的三单", "both", "weak", "", "review", replace, "-", "行业基础流程"},
		{"B07", "原基准保留，双线恢复", "both", "both", "", "same", stable, "-", ""},
		{"B08", "从同矿双线换为仓储", "both", "warehouse", "", "review", replace, "-", "行业不同"},
		{"B09", "同表出现矿业与医疗类别", "both", "mixed", "", "invalid", "", "-", "行业"},
		{"B10", "指定的旧批摘要不符", "both", "both", "wrong-anchor", "invalid", "", "-", "复核摘要"},
		{"B11", "只取旧批的第一组作为基准", "both", "both", "detached", "invalid", "", "-", "旧批次"},

		{"C01", "相同巡检步骤按设备分档", "split", "split", "", "same", stable, "-", ""},
		{"C02", "两类设备对调附件档", "split", "swap", "", "review", "1>1:changed/SR 2>2:changed/SR", "-", "附件档"},
		{"C03", "同序的不同档收敛为一档", "split", "merge", "", "review", replace, "-", "流程数量"},
		{"C04", "同序的一档再次分成两档", "merge", "split", "", "review", "1>0:missing 0>1:added 0>2:added", "-", "流程数量"},
		{"C05", "常规附件变成缺证据的标准档", "regular", "ordinary-empty", "", "review", "1>1:changed/R", "-", "档位依据+复核报告有变化"},

		{"D01", "首次导入分区重号的大序号事件", "", "sequence", "", "initial", "0>1:initial", "ok", ""},
		{"D02", "同三单改用跨日时区时间", "sequence", "time", "", "same", "1>1:same/=", "ok", ""},
		{"D03", "相同运输场景改为显式行业", "no-pumps", "sequence", "", "review", "1>1:changed/R", "ok", "行业判断的依据"},
		{"D04", "时区换算后两个事件并列", "sequence", "tied", "", "invalid", "", "-", "事件排序"},
		{"D05", "时间表混入另一行业设备", "sequence", "mixed-event", "", "invalid", "", "-", "行业"},
		{"D06", "仅一行漏填分区", "sequence", "partial", "", "invalid", "", "-", "分区"},
		{"D07", "同义环节换序号重复出现", "sequence", "repeat", "", "invalid", "", "-", "重复"},
		{"D08", "一张单缺归档", "sequence", "open", "", "invalid", "", "-", "未闭合"},

		{"E01", "普通表附件证据从 6/6 降至 4/6", "full", "ordinary-margin", "", "same", "1>1:same/=", "-", ""},
		{"E02", "事件表附件证据从 6/6 降至 4/6", "full", "margin", "", "review", "1>1:same/=", "load", "附件数"},
		{"E03", "事件表附件证据从 6/6 降至 3/6", "full", "below", "", "review", "1>1:changed/SR", "load", "附件数+附件档"},
		{"E04", "一张泵单跨两个档", "full", "mixed-load", "", "review", "1>1:same/=", "load", "附件数"},
		{"E05", "一张泵单出现两种班次", "full", "mixed-shift", "", "review", "1>1:same/=", "shift", "班次"},
		{"E06", "一张泵单缺班次，两班证据失效", "full", "no-shift", "", "review", "1>1:changed/SR", "shift", "交接班次+可用班次"},
		{"E07", "事件表常规附件全部缺失", "regular", "empty", "", "review", "1>1:changed/R", "load", "附件数+档位依据"},
		{"E08", "六张泵单附件数恢复完整", "full", "full", "", "same", "1>1:same/=", "ok", ""},
	}
}

func (t trial) variants() (old, request, reference int) {
	old = 1
	if t.mode == "inherit" {
		old = 7
	}
	if t.mode == "variant" {
		return old, 2, 2
	}
	return old, 0, old
}

func (t trial) validate(book map[string]sample) error {
	before, after := book[t.old], book[t.next]
	if (t.old != "" && before.reference == "") || after.input == "" || t.status != "invalid" && after.reference == "" {
		return errors.New("missing experiment input")
	}
	return nil
}
