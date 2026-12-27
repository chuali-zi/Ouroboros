package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	groups   = 3
	perGroup = 4
	orders   = groups * perGroup
)

// The synthetic labels are assigned independently in each table. A and B
// are two shifts of one drainage line. C is a different equipment and route.
var classes = [groups]struct {
	asset, shift, count string
	steps               []string
}{
	{"排水泵组", "早班", "18", []string{"班次交接", "设备巡检", "排水复核", "交接归档"}},
	{"排水泵组", "夜班", "18", []string{"班次交接", "设备巡检", "排水复核", "交接归档"}},
	{"矿用运输车", "早班", "3", []string{"班次交接", "运输交接", "交接归档"}},
}

type mask uint16

func (m mask) size() int        { return bits.OnesCount16(uint16(m)) }
func (m mask) has(i int) bool   { return m&(1<<i) != 0 }
func (m mask) losses(c int) int { return (m & (((1 << perGroup) - 1) << (perGroup * c))).size() }

func (m mask) labels() string {
	var names []string
	for i := 0; i < orders; i++ {
		if m.has(i) {
			names = append(names, fmt.Sprintf("%c%d", 'A'+i/perGroup, 1+i%perGroup))
		}
	}
	if len(names) == 0 {
		return "full"
	}
	return strings.Join(names, "+")
}

func combinations() []mask {
	out := []mask{0}
	for i := 0; i < orders; i++ {
		out = append(out, 1<<i)
	}
	for i := 0; i < orders; i++ {
		for j := i + 1; j < orders; j++ {
			out = append(out, 1<<i|1<<j)
		}
	}
	return out
}

type key struct{ partition, id string }
type table struct {
	rows    [][]string
	owner   []int // one slot per data record
	private bool
}

func sha(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func load(root string, private bool) (table, error) {
	name, hash := "mine-twelve.csv", "83b9bfbc935d7c98a10221c6b87ba1fc9e42d8dc7d0e8eb273015c77034b43ac"
	if private {
		name, hash = "mine-private.csv", "dca77bc39d53ece9ebbfa26e4f4433c07bfe8ee88c74850dd6c30605d85c8764"
	}
	b, err := os.ReadFile(filepath.Join(root, "examples", "intake", name))
	if err != nil {
		return table{}, err
	}
	b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	if sha(b) != hash {
		return table{}, errors.New("unexpected synthetic fixture revision")
	}
	records, err := csv.NewReader(bytes.NewReader(b)).ReadAll()
	if err != nil {
		return table{}, errors.New("invalid fixture CSV")
	}
	return classify(records, private)
}

// Group on the original two cells before using class labels or reducing
// columns. We preserve the exact surviving rows, including optional fields.
func classify(rows [][]string, private bool) (table, error) {
	var t table
	if len(rows) != 45 {
		return t, errors.New("expected 44 events")
	}
	h := rows[0]
	for _, name := range []string{"行业", "工单号", "设备类型", "环节", "事件序号", "附件数", "班次"} {
		if !slices.Contains(h, name) {
			return t, errors.New("missing fixture column")
		}
	}
	if private != slices.Contains(h, "工单分区") {
		return t, errors.New("unexpected key scope")
	}
	t.rows, t.private = rows, private
	partitions, ids := map[string]bool{}, map[string]bool{}
	slots := map[key]int{}
	var counts [groups]int
	var seen [orders]int
	for _, row := range rows[1:] {
		if len(row) != len(h) {
			return t, errors.New("invalid fixture width")
		}
		get := func(name string) string { return row[slices.Index(h, name)] }
		k := key{id: get("工单号")}
		if private {
			k.partition = get("工单分区")
		}
		if k.id == "" || private && k.partition == "" || get("行业") != "矿业" {
			return t, errors.New("incomplete order scope")
		}
		ids[k.id], partitions[k.partition] = true, true
		group := -1
		for j, c := range classes {
			if c.asset == get("设备类型") && c.shift == get("班次") && c.count == get("附件数") {
				group = j
			}
		}
		if group < 0 {
			return t, errors.New("unexpected synthetic class")
		}
		slot, known := slots[k]
		if !known {
			if counts[group] >= perGroup {
				return t, errors.New("too many orders in one class")
			}
			slot = group*perGroup + counts[group]
			counts[group]++
			slots[k] = slot
		}
		step, err := strconv.Atoi(get("事件序号"))
		path := classes[group].steps
		if slot/perGroup != group || err != nil || step < 1 || step > len(path) || path[step-1] != get("环节") || seen[slot]&(1<<step) != 0 {
			return t, errors.New("ambiguous or repeated event")
		}
		seen[slot] |= 1 << step
		t.owner = append(t.owner, slot)
	}
	if len(slots) != orders || private && (len(ids) != 4 || len(partitions) != 3) {
		return t, errors.New("incorrect number of distinct keys")
	}
	for slot, got := range seen {
		if bits.OnesCount(uint(got)) != len(classes[slot/perGroup].steps) {
			return t, errors.New("incomplete order")
		}
	}
	return t, nil
}

func (t table) omit(m mask) []byte {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	_ = w.Write(t.rows[0])
	for i, id := range t.owner {
		if !m.has(id) {
			_ = w.Write(t.rows[i+1])
		}
	}
	w.Flush()
	return b.Bytes()
}
