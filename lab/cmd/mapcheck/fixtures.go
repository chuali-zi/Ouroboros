package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Literal source rows and human labels. Every object and stage here belongs
// to a synthetic business, never to an enterprise export.
type route struct {
	industry, object string
	stages           []string
	load, shift      string
	n                int
}

var (
	transport = route{"矿业", "矿用运输车", []string{"班次交接", "运输交接", "交接归档"}, "3", "早班", 3}
	drain     = route{"矿业", "排水泵组", []string{"班次交接", "设备巡检", "排水复核", "交接归档"}, "18", "夜班", 3}
	stock     = route{"仓储物流", "周转箱组", []string{"收货登记", "上架核对", "拣配复核", "装箱复核", "发运交接"}, "8", "中班", 3}
	assembly  = route{"制造业", "成型工位", []string{"生产领料", "首件确认", "工序巡检", "成品复核", "完工交接"}, "18", "早班", 3}
	health    = route{"医疗设备后勤", "转运推车", []string{"到库登记", "科室领用", "保养核对", "归还复查", "资产归档"}, "3", "夜班", 3}
)

type mapping struct {
	Schema  string                       `json:"schema"`
	Scope   string                       `json:"scope"`
	Columns map[string]string            `json:"columns"`
	Codes   map[string]map[string]string `json:"codes,omitempty"`
}
type table [][]string

func readTable(s string) table {
	m, err := csv.NewReader(strings.NewReader(s)).ReadAll()
	if err != nil {
		panic("invalid fixed CSV")
	}
	return m
}
func (m table) copy() table {
	out := make(table, len(m))
	for i, r := range m {
		out[i] = slices.Clone(r)
	}
	return out
}
func (m table) text() string {
	var b bytes.Buffer
	if err := csv.NewWriter(&b).WriteAll(m); err != nil {
		panic("cannot encode fixed CSV")
	}
	return b.String()
}

type fixture struct {
	plain, encoded table
	plan           mapping
	original       string
}

func (f fixture) alter(change func(*fixture)) fixture {
	f.plain = f.plain.copy()
	f.encoded = f.encoded.copy()
	f.original = ""
	f.plan.Columns = maps.Clone(f.plan.Columns)
	f.plan.Codes = maps.Clone(f.plan.Codes)
	for role, words := range f.plan.Codes {
		f.plan.Codes[role] = maps.Clone(words)
	}
	change(&f)
	return f
}
func (f fixture) config() string {
	if f.original != "" {
		return f.original
	}
	b, err := json.Marshal(f.plan)
	if err != nil {
		panic("invalid fixed mapping")
	}
	return string(b)
}
func (f fixture) pos(role string) int {
	n := slices.Index(f.encoded[0], f.plan.Columns[role])
	if n < 0 {
		panic("missing fixture column")
	}
	return n
}
func (f fixture) rename(role, name string) {
	f.encoded[0][f.pos(role)] = name
	f.plan.Columns[role] = name
}
func (f fixture) recode(role, old, new string) {
	i := f.pos(role)
	for _, r := range f.encoded[1:] {
		if r[i] == old {
			r[i] = new
		}
	}
	codes := f.plan.Codes[role]
	codes[new] = codes[old]
	delete(codes, old)
}
func (f fixture) source(role, target string) string {
	for code, value := range f.plan.Codes[role] {
		if value == target {
			return code
		}
	}
	panic("missing fixture code")
}
func (f fixture) omit(role string) {
	j := f.pos(role)
	for i := range f.encoded {
		f.encoded[i] = slices.Delete(f.encoded[i], j, j+1)
	}
	j = slices.Index(f.plain[0], role)
	for i := range f.plain {
		f.plain[i] = slices.Delete(f.plain[i], j, j+1)
	}
	delete(f.plan.Columns, role)
	delete(f.plan.Codes, role)
}

// The standard input is authored first. The generator replaces selected
// values with distinct private codes. It never decodes a user mapping.
func coded(plain table, roles ...string) fixture {
	m := mapping{"ouroboros-mapping-v1", "global", map[string]string{}, map[string]map[string]string{}}
	f := fixture{plain, plain.copy(), m, ""}
	for j, role := range plain[0] {
		if role == "工单分区" {
			f.plan.Scope = "partitioned"
		}
		name := fmt.Sprintf("MC-FIELD-%d", j)
		f.plan.Columns[role] = name
		f.encoded[0][j] = name
		if !slices.Contains(roles, role) {
			continue
		}
		mapping := map[string]string{}
		inverse := map[string]string{}
		for _, r := range f.encoded[1:] {
			v := r[j]
			if v == "" {
				continue
			}
			if mapping[v] == "" {
				code := fmt.Sprintf("MC-CODE-%d-%d", j, len(mapping))
				mapping[v], inverse[code] = code, v
			}
			r[j] = mapping[v]
		}
		f.plan.Codes[role] = inverse
	}
	return f
}
func full(plain table) fixture { return coded(plain, "行业", "设备类型", "环节", "班次") }
func orders(routes ...route) table {
	t := table{{"行业", "工单号", "设备类型", "环节", "事件序号", "附件数", "班次"}}
	num := 0
	for _, r := range routes {
		for i := 0; i < r.n; i++ {
			num++
			for j, v := range r.stages {
				load, shift := "", ""
				if j == len(r.stages)-1 {
					load, shift = r.load, r.shift
				}
				t = append(t, []string{r.industry, fmt.Sprintf("MC-REF-%03d", num), r.object, v, strconv.Itoa((j + 1) * 900), load, shift})
			}
		}
	}
	return t
}

var pins = map[string]string{
	"mine-codes.csv":    "bbb67be091b6a07bb60076b9312fc536cf1c37e949eb3bb378c8cf7d2aa17fa6",
	"mine-mapping.json": "47e12521b200ed0fe81e0212d7502a0ff18190faf5f45f0a404b1fdabd80a102",
	"mine-sequence.csv": "205c9fde084fb1695d5c4e3c769a00b343fc615855fffdfbb810560b80ec31ae",
	"mine-time.csv":     "83189f15518da07b1cedb08c5eb02dbc6173130f49818f26d5e1302b65665e7f",
}

func public(root string) (fixture, fixture, error) {
	raw := map[string]string{}
	for name, hash := range pins {
		buf, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			return fixture{}, fixture{}, err
		}
		text := strings.ReplaceAll(string(buf), "\r\n", "\n")
		if digest(text) != hash {
			return fixture{}, fixture{}, fmt.Errorf("unexpected public fixture %s", name)
		}
		raw[name] = text
	}
	f := fixture{plain: readTable(raw["mine-sequence.csv"]), encoded: readTable(raw["mine-codes.csv"]), original: raw["mine-mapping.json"]}
	if err := json.Unmarshal([]byte(f.original), &f.plan); err != nil {
		return fixture{}, fixture{}, err
	}
	return f, full(readTable(raw["mine-time.csv"])), nil
}
