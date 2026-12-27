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

type rawTable [][]string
type key struct{ part, id string }
type input struct {
	raw            rawTable
	idCol, partCol int
	orders         []key
	book           []byte
}

func (s input) keyOf(row []string) key {
	k := key{id: row[s.idCol]}
	if s.partCol >= 0 {
		k.part = row[s.partCol]
	}
	return k
}

// Delete by the actual pair of source cells. Keep all other cells in their
// original order. No normalization, case hashing or removal by row position.
func (s input) csvWithout(index int) []byte {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	for i, row := range s.raw {
		if i != 0 && index >= 0 && s.keyOf(row) == s.orders[index] {
			continue
		}
		_ = w.Write(row)
	}
	w.Flush()
	return buf.Bytes()
}

func (rows rawTable) encode(partitioned bool) []byte {
	columns := map[string]string{}
	codes := map[string]map[string]string{}
	scope := "global"
	if partitioned {
		scope = "partitioned"
	}
	for j, role := range rows[0] {
		field := "DX-FIELD-" + strconv.Itoa(j)
		columns[role] = field
		rows[0][j] = field
		switch role {
		case "行业", "设备类型", "环节", "班次":
			words, reverse := map[string]string{}, map[string]string{}
			for _, row := range rows[1:] {
				v := row[j]
				if v == "" {
					continue
				}
				if words[v] == "" {
					code := fmt.Sprintf("DX-CODE-%d-%d", j, len(words))
					words[v] = code
					reverse[code] = v
				}
				row[j] = words[v]
			}
			codes[role] = reverse
		}
	}
	b, err := json.Marshal(map[string]any{"schema": "ouroboros-mapping-v1", "scope": scope, "columns": columns, "codes": codes})
	if err != nil {
		panic("invalid synthetic codebook")
	}
	return b
}

func position(style format, order, step int) string {
	if style.fault == "ordinary" {
		return strconv.Itoa(step + 1)
	}
	if !style.timed {
		return strconv.Itoa((step+1)*1000 + order)
	}
	if style.fault == "tie" && order == 0 && step == 1 {
		step = 0
	}
	offset := []int{8, -5, 0, -3, 2}[step]
	t := time.Date(2026, time.February, 1, 0, step+1, order, 0, time.UTC)
	return t.In(time.FixedZone("", offset*3600)).Format(time.RFC3339)
}

func (t trial) generate() input {
	f := t.style
	sequence := "事件序号"
	if f.timed {
		sequence = "事件时间"
	}
	if f.fault == "ordinary" {
		sequence = "序号"
	}
	header := []string{"行业", "工单号", "设备类型", "环节", sequence, "附件数", "班次"}
	source := input{partCol: -1, idCol: 1}
	if f.partitioned {
		source.partCol = len(header)
		header = append(header, "工单分区")
	}
	source.raw = rawTable{header}
	// Deliberately interleave work orders and reverse the event order.
	for j := 4; j >= 0; j-- {
		for i, v := range t.items {
			if j >= len(v.steps) {
				continue
			}
			n := i
			if f.partitioned {
				n = i / 2
			}
			row := []string{v.domain, fmt.Sprintf("DX-ID-%03d", n), v.asset, v.steps[j], position(f, i, j), "", ""}
			if v.alias {
				row[2] = "矿卡"
				row[3] = []string{"交接班", "车辆交接", "归档"}[j]
			}
			if v.countAt&(1<<j) != 0 {
				row[5] = v.load
			}
			if v.shiftAt&(1<<j) != 0 {
				row[6] = v.shift
			}
			if f.partitioned {
				row = append(row, "DX-AREA-"+strconv.Itoa(i%2))
			}
			source.raw = append(source.raw, row)
		}
	}
	if f.mapped {
		source.book = source.raw.encode(f.partitioned)
	}
	switch f.fault {
	case "unknown":
		source.raw[1][3] = "DX-MISSING"
	case "partition":
		source.raw[1][source.partCol] = ""
	}
	for _, row := range source.raw[1:] {
		k := source.keyOf(row)
		if !slices.Contains(source.orders, k) {
			source.orders = append(source.orders, k)
		}
	}
	return source
}

// A design-level count from the assigned canonical labels before any
// aliases, custom codes, time zones, order numbers, or positions are added.
// This count predicts the limit branch only. Every real order still gets
// removed separately when computing the external reference.
func (t trial) structures() int {
	seen := map[string]bool{}
	for _, v := range t.items {
		var signature strings.Builder
		signature.WriteString(v.asset)
		// These labels cover only the counts chosen for our fixtures.
		var bin string
		switch v.load {
		case "3", "4":
			bin = "small"
		case "8":
			bin = "regular"
		case "18":
			bin = "large"
		default:
			panic("unlabelled synthetic load")
		}
		for j, s := range v.steps {
			load, shift := "", ""
			if v.countAt&(1<<j) != 0 {
				load = bin
			}
			if v.shiftAt&(1<<j) != 0 {
				shift = v.shift
			}
			fmt.Fprintf(&signature, "/%s,%s,%s", s, load, shift)
		}
		seen[signature.String()] = true
	}
	return len(seen)
}
