package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A closed work order. The order of these canonical routes also specifies
// the expected ordering of the output flows.
type route struct {
	n               int
	industry, asset string
	stages          []string
}

func (s source) routes() []route {
	truck := route{4, "矿业", "矿用运输车", []string{"班次交接", "运输交接", "交接归档"}}
	pump := route{4, "矿业", "排水泵组", []string{"班次交接", "设备巡检", "排水复核", "交接归档"}}
	stock := route{4, "仓储物流", "周转箱组", []string{"收货登记", "上架核对", "拣配复核", "发运交接"}}
	factory := route{4, "制造业", "成型工位", []string{"生产领料", "首件确认", "工序巡检", "成品复核", "完工交接"}}
	switch s.kind {
	case "haul":
		return []route{truck}
	case "stock":
		return []route{stock}
	case "dual", "thin":
		if s.kind == "thin" {
			pump.n--
		}
		return []route{pump, truck}
	case "medical":
		return []route{{4, "医疗设备后勤", "转运推车", []string{"到库登记", "科室领用", "保养核对", "归还复查", "资产归档"}}}
	case "factory", "payload":
		if s.kind == "payload" {
			factory.n = 16
		}
		return []route{factory}
	case "rows":
		stock.n = 1024
		return []route{stock}
	}
	panic("unknown fixture")
}

type grid [][]string

func (g grid) csv(bom bool) []byte {
	var b bytes.Buffer
	if bom {
		b.WriteString("\ufeff")
	}
	w := csv.NewWriter(&b)
	w.UseCRLF = bom
	if err := w.WriteAll(g); err != nil {
		panic("invalid fixture encoding")
	}
	return b.Bytes()
}

func (s source) when(step int) string {
	if s.ordinary {
		return strconv.Itoa(step + 1)
	}
	if !s.timed {
		return strconv.Itoa(1000 * (step + 1))
	}
	zone := time.FixedZone("", []int{8, -3, 0, 5, -5}[step]*3600)
	return time.Date(2026, 4, 1, 0, step+1, 0, 0, time.UTC).In(zone).Format(time.RFC3339)
}

// Generate the clean control first. Unknown source columns are never needed
// to reconstruct this control, and no production CSV filter is called.
func (s source) core() grid {
	sortKey := "事件序号"
	if s.timed {
		sortKey = "事件时间"
	} else if s.ordinary {
		sortKey = "序号"
	}
	header := []string{"设备类型", "行业", "附件数", "工单号", "班次", "环节", sortKey}
	if s.partition {
		header = append(header, "工单分区")
	}
	key := "MX-KEY"
	if s.newKeys {
		key = "MX-OTHER"
	}
	rows := grid{header}
	for branch, line := range s.routes() {
		for step := len(line.stages) - 1; step >= 0; step-- {
			for n := 0; n < line.n; n++ {
				row := []string{line.asset, line.industry, "", fmt.Sprintf("%s-%04d", key, n), "", line.stages[step], s.when(step)}
				if step == len(line.stages)-1 {
					row[2], row[4] = "3", "早班"
					if s.missingShift && n == 0 {
						row[4] = ""
					}
				}
				if s.partition {
					row = append(row, fmt.Sprintf("%s-G%d", key, branch))
				}
				rows = append(rows, row)
			}
		}
	}
	return rows
}

type codebook struct {
	Schema  string                       `json:"schema"`
	Scope   string                       `json:"scope"`
	Columns map[string]string            `json:"columns"`
	Codes   map[string]map[string]string `json:"codes"`
}

func (g grid) encode(partitioned bool) codebook {
	d := codebook{"ouroboros-mapping-v1", "global", map[string]string{}, map[string]map[string]string{}}
	if partitioned {
		d.Scope = "partitioned"
	}
	for j, role := range g[0] {
		d.Columns[role] = fmt.Sprintf("MX-FIELD-%02d", j)
		g[0][j] = d.Columns[role]
		switch role {
		case "行业", "设备类型", "环节", "班次":
			d.Codes[role] = map[string]string{}
			source := map[string]string{}
			for _, row := range g[1:] {
				v := row[j]
				if v == "" {
					continue
				}
				if source[v] == "" {
					code := fmt.Sprintf("MX-VAL-%d-%d", j, len(source))
					source[v], d.Codes[role][code] = code, v
				}
				row[j] = source[v]
			}
		}
	}
	return d
}

func (b codebook) bytes() []byte {
	if b.Columns == nil {
		return nil
	}
	out, err := json.Marshal(b)
	if err != nil {
		panic("invalid mapping fixture")
	}
	return out
}

type document struct{ csv, mapping []byte }

func (t trial) build() (clean, actual document) {
	s := t.form
	g := s.core()
	var dict codebook
	if s.mapped {
		dict = g.encode(s.partition)
	}
	clean = document{g.csv(s.bom), dict.bytes()}
	if t.role != "" {
		j := slices.Index(g[0], dict.Columns[t.role])
		g[0][j], dict.Columns[t.role] = t.reserved, t.reserved
	}
	switch t.fault {
	case "mixed":
		g[1][1] = "医疗设备后勤"
	case "key":
		g[1][3] = "NaN"
	case "space":
		g[1][3] = "MX-KEY 0"
	case "part":
		g[1][7] = ""
	case "placeholder":
		g[1][7] = "nONe"
	case "unknown":
		g[1][5] = "MX-UNDEFINED"
	case "tie":
		g[1][6] = s.when(3)
	case "open":
		g = slices.Delete(g, 1, 2)
	case "rows+":
		// Each order remains closed. Add the optional packing step to one
		// of them, between pick verification (3000) and dispatch (4000).
		row := slices.Clone(g[1])
		row[5], row[6] = "装箱复核", "3500"
		g = append(g, row)
	}

	for k, label := range t.extra {
		j := []int{0, len(g[0]) / 2, len(g[0]), (k * 5) % (len(g[0]) + 1)}[t.position]
		for i, row := range g {
			value := label
			if i != 0 {
				value = fmt.Sprintf("MX-PRIVATE-%s-%d-%d", t.id, i, k)
				if i == 1 {
					value += ",\"MX-QUOTE\"\nMX-NEXT"
				}
				switch t.fault {
				case "empty":
					value = ""
				case "other-domain":
					value += "\n行业,工单号,设备类型,环节\n医疗设备后勤,MX-FRAGMENT,转运推车,保养核对"
				case "unscoped":
					value = "MX-PERSON-" + row[0]
				}
			}
			g[i] = slices.Insert(row, j, value)
		}
	}
	last := len(g[0]) - 1
	switch t.fault {
	case "cell", "cell+":
		// The decoded UTF-8 length is the bound, excluding CSV quoting.
		value := g[1][last] + "样"
		value += strings.Repeat("x", (16<<10)-len(value))
		if t.fault == "cell+" {
			value += "x"
		}
		g[1][last] = value
	case "file", "file+":
		fill := (1 << 20) - len(g.csv(s.bom))
		if t.fault == "file+" {
			fill++
		}
		for i := 1; i < len(g); i++ {
			n := fill / (len(g) - i)
			g[i][last] += strings.Repeat("x", n)
			fill -= n
		}
	case "short":
		g[len(g)-1] = g[len(g)-1][:last]
	case "utf8":
		g[1][last] += "\xff"
	}
	actual = document{g.csv(s.bom), dict.bytes()}
	if t.fault == "quote" {
		pos := bytes.LastIndexByte(actual.csv, ',')
		actual.csv = slices.Insert(actual.csv, pos+1, '"')
	}
	return clean, actual
}
