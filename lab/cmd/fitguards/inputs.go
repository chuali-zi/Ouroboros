package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"slices"
	"strconv"
)

// All inputs are constructed here. No business records or profile files
// are read from disk. Markers provide a simple, limited leak check.
const sentinel = "GUARD_PRIVATE_"

func bundle(v any) []byte {
	data, e := json.Marshal(v)
	if e != nil {
		panic(e)
	}
	return append(data, '\n')
}

type sheet [][]string

func (s sheet) csv() []byte {
	var b bytes.Buffer
	if e := csv.NewWriter(&b).WriteAll(s); e != nil {
		panic(e)
	}
	return b.Bytes()
}

func warehouse(mode string) []byte {
	var rows []map[string]any
	for n := 1; n <= 3; n++ {
		for j, action := range []string{"收货", "拣货", "发运"} {
			k := []string{"入库单号", "出库单号", "出库单号"}[j]
			id := n
			r := map[string]any{"仓库": sentinel + "SITE", "序号": j + 1, "环节": action}
			switch mode {
			case "cross":
			case "same":
				r["工单分区"] = sentinel + "A"
			case "one":
				if j > 0 && n != 1 {
					id += 100
				}
			case "generic":
				if j == 0 {
					k = "工单号"
				}
			case "separate":
				r["工单分区"] = sentinel + []string{"A", "B", "B"}[j]
			case "unique":
				if j > 0 {
					id += 100
				}
			case "aliases":
				k = []string{"工单号", "工单编号", "work order id"}[j]
			case "uniform":
				k = "工单号"
			default:
				panic("unknown warehouse mode")
			}
			r[k] = id
			rows = append(rows, r)
		}
	}
	if mode == "one" {
		slices.Reverse(rows)
	}
	return bundle(rows)
}

const (
	pump    = "排水泵"
	truck   = "矿卡"
	fan     = "风机"
	light   = 1
	heavy   = 16
	inspect = "巡检"
	drain   = "排水复核"
)

type group struct {
	asset        string
	number, load int
}

func mine(middle string, groups ...group) sheet {
	rows := sheet{{"矿区", "井筒", "工单号", "设备类型", "环节", "序号", "附件数", "备注"}}
	id := 0
	for _, g := range groups {
		for n := 0; n < g.number; n++ {
			id++
			for i, name := range []string{"交接班", middle, "归档"} {
				rows = append(rows, []string{sentinel + "M", sentinel + "W", strconv.Itoa(id), g.asset, name, strconv.Itoa(i + 1), strconv.Itoa(g.load), sentinel + "NOTE"})
			}
		}
	}
	return rows
}

// Keep every original step. One duplicate second-step row tests only
// the extra object, with the same ID, ordinal, attachment count and name.
func overlap(pumps int, which, extra string) []byte {
	s := mine(inspect, group{pump, pumps, light}, group{truck, 3, heavy})
	pos := 2
	if which == truck {
		pos += 3 * pumps
	}
	row := slices.Clone(s[pos])
	row[3] = extra
	return append(s, row).csv()
}

func markers(ids ...string) []byte {
	s := mine(drain, group{pump, len(ids), light})
	for i, row := range s[1:] {
		row[2] = ids[i/3]
	}
	return s.csv()
}
