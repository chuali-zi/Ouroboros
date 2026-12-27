package main

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	gaps  = "互补步骤"
	same  = "同序异档"
	mixed = "跨行业"
)

// Source terms and expected labels are specified separately here. None
// of the cross-industry cases needs a diagnostic keyword in a single row.
type sector struct {
	code, name    string
	headers       [2]string
	event, stage  [4]string // entry, either intermediate step, exit
	asset, object [2]string
}

var sectors = []sector{
	{"mining", "矿业", [2]string{"矿区", "井筒"},
		[4]string{"交接班", "巡检", "排水巡检", "归档"}, [4]string{"班次交接", "设备巡检", "排水复核", "交接归档"},
		[2]string{"排水泵", "风机"}, [2]string{"排水泵组", "通风机组"}},
	{"logistics", "仓储物流", [2]string{"仓库编号", "拣货波次"},
		[4]string{"收货", "拣货", "装箱", "发运"}, [4]string{"收货登记", "拣配复核", "装箱复核", "发运交接"},
		[2]string{"托盘", "周转箱"}, [2]string{"整托货位", "周转箱组"}},
	{"manufacturing", "制造业", [2]string{"车间", "产线"},
		[4]string{"领料", "过程检查", "终检", "完工"}, [4]string{"生产领料", "工序巡检", "成品复核", "完工交接"},
		[2]string{"冲床", "装配台"}, [2]string{"冲压工位", "装配单元"}},
	{"medical", "设备后勤", [2]string{"院区", "设备科"},
		[4]string{"收件", "保养", "归还", "归档"}, [4]string{"到库登记", "保养核对", "归还复查", "资产归档"},
		[2]string{"转运车", "器材柜"}, [2]string{"转运推车", "器材储存柜"}},
}

type trial struct {
	a, b      int
	kind      string
	n, reused int
}

func grid() []trial {
	var all []trial
	for a := range sectors {
		appendSeries := func(kind string, b int) {
			for _, n := range []int{3, 6, 9} {
				for c := 1; c <= n; c++ {
					all = append(all, trial{a, b, kind, n, c})
				}
			}
		}
		appendSeries(gaps, a)
		appendSeries(same, a)
		for b := range sectors {
			if a != b {
				appendSeries(mixed, b)
			}
		}
	}
	return all
}

func encode(rows [][]string) []byte {
	var b bytes.Buffer
	if err := csv.NewWriter(&b).WriteAll(rows); err != nil {
		panic(err)
	} // bytes.Buffer
	return b.Bytes()
}

// The independent reference uses globally unique synthetic order numbers.
// Its bytes do not depend on how many local numbers the two sites shared.
func (t trial) input(mode string) []byte {
	h := sectors[t.a].headers
	cols := []string{h[0], h[1], "工单号", "设备类型", "环节", "序号", "附件数", "班次"}
	if mode == "part" {
		cols = append(cols, "工单分区")
	}
	rows := [][]string{cols}
	for side, index := range []int{t.a, t.b} {
		if t.kind == "transfer" && side == 1 {
			break
		}
		tag := []string{"A", "B"}[side]
		s := sectors[index]
		phases := []int{0, 1, 3}
		asset, qty, shift := s.asset[0], "2", "早班"
		if side == 1 {
			switch t.kind {
			case gaps:
				phases[1] = 2
			case same:
				asset, qty, shift = s.asset[1], "18", "夜班"
			}
		}
		for i := 1; i <= t.n; i++ {
			num := i
			if side == 1 && i > t.reused {
				num += 100
			}
			id := fmt.Sprintf("FT-ID-%03d", num)
			if mode == "unique" {
				id = fmt.Sprintf("FT-%s-%03d", tag, i)
			}
			for _, k := range phases {
				site := "FT-SITE-" + tag
				if t.kind == "transfer" && k == 3 {
					site = "FT-DROPOFF"
				}
				if mode == "hidden" {
					site = ""
				}
				r := []string{site, "FT-ZONE", id, asset, s.event[k], strconv.Itoa(10 * (k + 1)), qty, shift}
				if mode == "part" {
					r = append(r, "FT-PART-"+tag)
				}
				rows = append(rows, r)
			}
		}
	}
	slices.SortStableFunc(rows[1:], func(x, y []string) int {
		for _, key := range []int{5, 2, 0} {
			if cmp := strings.Compare(x[key], y[key]); cmp != 0 {
				return cmp
			}
		}
		return 0
	})
	return encode(rows)
}

// Two distinct business histories. With no site values or partitions
// the reader receives exactly the same 18 data rows for both histories.
func twins(two bool, mode string) []byte {
	cols := []string{"矿区", "井筒", "工单号", "设备类型", "环节", "序号", "附件数"}
	if mode == "part" {
		cols = append(cols, "工单分区")
	}
	rows := [][]string{cols}
	for i := 1; i <= 3; i++ {
		orders := [][]int{{0, 0, 1, 2, 3, 3}} // duplicate entry and exit
		if two {
			orders = [][]int{{0, 1, 3}, {0, 2, 3}}
		}
		for j, events := range orders {
			tag := []string{"A", "B"}[j]
			site := ""
			if mode == "local" {
				site = "FT-SITE-" + tag
			}
			for _, k := range events {
				r := []string{site, "", "FT-T-" + strconv.Itoa(i), "排水泵", sectors[0].event[k], strconv.Itoa(10 * (k + 1)), "2"}
				if mode == "part" {
					r = append(r, "FT-P-"+tag)
				}
				rows = append(rows, r)
			}
		}
	}
	slices.SortStableFunc(rows[1:], func(x, y []string) int {
		if x[2] != y[2] {
			return strings.Compare(x[2], y[2])
		}
		return strings.Compare(x[5], y[5])
	})
	return encode(rows)
}

func sample(id, mode string) ([]byte, error) {
	if id == "twin-one" || id == "twin-two" {
		if mode == "local" || mode == "part" || mode == "hidden" {
			return twins(id == "twin-two", mode), nil
		}
	} else if id == "transfer" && (mode == "local" || mode == "hidden") {
		return (trial{kind: "transfer", n: 6}).input(mode), nil
	} else if n, e := strconv.Atoi(id); e == nil && (mode == "local" || mode == "part" || mode == "unique") {
		if all := grid(); n > 0 && n <= len(all) {
			return all[n-1].input(mode), nil
		}
	}
	return nil, fmt.Errorf("use a fixed row number 1–360 with local, part, unique, or a control as documented")
}
