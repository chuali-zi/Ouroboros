package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"math/rand"
	"slices"
	"strconv"
	"strings"
)

// Each synthetic source can be printed without running the product. The
// adapter gets only the serialized table, never the labels in cases.go.
type specimen struct {
	fields  []string
	rows    []map[string]string
	tickets int
}

const marker = "FMX-"

func table(hints string) *specimen {
	h := strings.Fields(hints)
	return &specimen{fields: append(h, strings.Fields("工单号 设备类型 环节 步骤号 班次 附件数 人员 备注")...)}
}

type batch struct {
	n                 int
	equipment, events string
	attachments       int
	shifts            string
}

func (s *specimen) add(b batch) *specimen {
	shifts := strings.Split(b.shifts, " ")
	events := strings.Split(b.events, " ")
	for i := 0; i < b.n; i++ {
		s.tickets++
		for j, stage := range events {
			row := map[string]string{
				"工单号": fmt.Sprintf("%sT%03d", marker, s.tickets), "设备类型": b.equipment,
				"步骤号": strconv.Itoa(j + 1), "环节": stage, "班次": shifts[i%len(shifts)],
				"附件数": strconv.Itoa(b.attachments),
				"人员":  fmt.Sprintf("%sSTAFF-%d", marker, i),
				// Words from all four sectors in a free-text column should
				// have no influence, even if placed on separate lines.
				"备注": marker + "NOTE 矿卡, 科室领用\n拣货复核 和 首检",
			}
			for _, f := range s.fields {
				if _, ok := row[f]; !ok {
					row[f] = marker + "SITE-" + f
				}
			}
			s.rows = append(s.rows, row)
		}
	}
	return s
}

func (s *specimen) column(name, value string) *specimen {
	if !slices.Contains(s.fields, name) {
		s.fields = append(s.fields, name)
	}
	for _, r := range s.rows {
		r[name] = value
	}
	return s
}

func (s *specimen) remove(name string) *specimen {
	s.fields = slices.DeleteFunc(s.fields, func(x string) bool { return x == name })
	for _, r := range s.rows {
		delete(r, name)
	}
	return s
}

func (s *specimen) also(row int, key, value string) *specimen {
	clone := map[string]string{}
	for k, v := range s.rows[row] {
		clone[k] = v
	}
	clone[key] = value
	s.rows = append(s.rows, clone)
	return s
}

// These transformations preserve the business facts. A fresh, local PRNG
// makes the examples reproducible without affecting other tests.
var modes = []string{"csv", "identity", "order", "repeat", "json", "combined"}

func (s *specimen) encode(mode string) ([]byte, int, error) {
	if !slices.Contains(modes, mode) {
		return nil, 0, fmt.Errorf("unknown mode %q", mode)
	}
	all := mode == "combined"
	asJSON := all || mode == "json"
	order := all || mode == "order"
	change := all || mode == "identity"
	duplicate := all || mode == "repeat"
	rng := rand.New(rand.NewSource(72453))
	h := slices.Clone(s.fields)
	if order {
		rng.Shuffle(len(h), func(i, j int) { h[i], h[j] = h[j], h[i] })
	}
	// Use the same spelling within each logical identifier. Distinct
	// identifiers cannot collide because the increment is also encoded.
	ids := map[string]string{}
	rows := make([]map[string]string, 0, len(s.rows))
	for _, source := range s.rows {
		r := map[string]string{}
		for _, key := range h {
			value := source[key]
			if change && strings.HasPrefix(value, marker) {
				id := ids[value]
				if id == "" {
					id = fmt.Sprintf("%sD%04d-%016x", marker, len(ids), rng.Uint64())
					ids[value] = id
				}
				value = id
			}
			if all && key == "附件数" {
				if n, e := strconv.Atoi(value); e == nil && n >= 0 {
					switch {
					case n <= 4:
						value = strconv.Itoa(rng.Intn(5))
					case n <= 12:
						value = strconv.Itoa(5 + rng.Intn(8))
					default:
						value = strconv.Itoa(13 + rng.Intn(200))
					}
				}
			}
			if order && key == "步骤号" {
				if n, e := strconv.Atoi(value); e == nil && n > 0 && n < 30 {
					value = strconv.Itoa(7*n + 3)
				}
			}
			r[key] = value
		}
		copies := 1
		if duplicate {
			copies += rng.Intn(4)
		}
		for i := 0; i < copies; i++ {
			rows = append(rows, r)
		}
	}
	if order {
		rng.Shuffle(len(rows), func(i, j int) { rows[i], rows[j] = rows[j], rows[i] })
	}
	if asJSON {
		var payload any = map[string][]string{"columns": h}
		if len(rows) > 0 {
			data := make([]map[string]any, 0, len(rows))
			for _, r := range rows {
				item := map[string]any{}
				for _, key := range h {
					v := r[key]
					item[key] = v
					if key == "步骤号" || key == "附件数" {
						if n, e := strconv.Atoi(v); e == nil {
							item[key] = n
						}
					}
				}
				data = append(data, item)
			}
			payload = data
		}
		b, e := json.Marshal(payload)
		return append(b, '\n'), len(rows), e
	}
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	if e := w.Write(h); e != nil {
		return nil, 0, e
	}
	for _, row := range rows {
		fields := make([]string, len(h))
		for i, k := range h {
			fields[i] = row[k]
		}
		if e := w.Write(fields); e != nil {
			return nil, 0, e
		}
	}
	w.Flush()
	return b.Bytes(), len(rows), w.Error()
}
