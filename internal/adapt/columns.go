package adapt

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"math/bits"
	"strings"
	"unicode/utf8"
)

// ColumnUse describes a source column by position alone. It never contains
// a user-provided field name. Needed refers to the synthetic event table.
type ColumnUse struct {
	Index  int    `json:"index"`
	Role   string `json:"role"`
	Use    string `json:"use"`
	Needed bool   `json:"needed"`
}

// ColumnPlan is a header preflight, not an authorization to import records.
// Ready says only whether all three event keys were present in the input.
type ColumnPlan struct {
	Rows     []ColumnUse `json:"rows"`
	Skeleton string      `json:"skeleton"`
	Ready    bool        `json:"ready"`
	Industry string      `json:"industry"`
}

var ErrColumns = errors.New("表头预检只接受一行 CSV 列名或仅含 columns 的 JSON 字段列表。请移除数据行，检查重复列和格式")

// Use only full words from the local catalog in the output. A source column
// may be an industry cue and a business field at the same time.
var guidance = [fieldCount]struct {
	role, use, title string
	needed           bool
}{
	unused:      {"其他", "无需提供", "", false},
	industry:    {"行业", "可选，填写受控行业", "行业", false},
	partition:   {"工单分区", "重号时提供，每行填写匿名分区", "工单分区", false},
	reference:   {"工单编号", "本机关联", "工单号", true},
	phase:       {"环节", "识别业务步骤", "环节", true},
	sequence:    {"环节序号", "排列业务步骤", "环节序号", true},
	equipment:   {"设备类型", "可选，填写设备类别", "设备类型", false},
	attachments: {"附件数", "可选，填写合成份数", "附件数", false},
	shift:       {"班次", "可选，填写班次类别", "班次", false},
}

// Refuse tables before invoking a row parser. A JSON object must contain
// exactly one key, even if a decoder would otherwise merge duplicate keys.
func columnNames(raw []byte) ([]string, error) {
	if len(raw) > MaxBytes {
		return nil, ErrLimit
	}
	if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return nil, ErrColumns
	}
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] == '[' {
		return nil, ErrColumns
	}
	if trimmed[0] == '{' {
		d := json.NewDecoder(bytes.NewReader(trimmed))
		if !delim(d, '{') {
			return nil, ErrColumns
		}
		key, e := d.Token()
		if e != nil || key != "columns" || !delim(d, '[') {
			return nil, ErrColumns
		}
		var names []string
		for d.More() {
			if len(names) >= MaxColumns {
				return nil, ErrLimit
			}
			token, e := d.Token()
			s, ok := token.(string)
			if e != nil || !ok || strings.ContainsAny(s, "\r\n\x00") {
				return nil, ErrColumns
			}
			names = append(names, s)
		}
		if !delim(d, ']') || !delim(d, '}') {
			return nil, ErrColumns
		}
		if _, e = d.Token(); e != io.EOF {
			return nil, ErrColumns
		}
		return names, nil
	}
	if bytes.HasSuffix(raw, []byte("\n")) {
		raw = bytes.TrimSuffix(raw[:len(raw)-1], []byte("\r"))
	}
	if bytes.ContainsAny(raw, "\r\n") {
		return nil, ErrColumns
	}
	// Bound CSV field-index allocation before parsing. A 256-byte name
	// can at most double in size when quoted, plus quotes and a comma.
	if len(raw) > MaxColumns*(256*2+3) {
		return nil, ErrLimit
	}
	h, e := csv.NewReader(bytes.NewReader(raw)).Read()
	if e != nil {
		return nil, ErrColumns
	}
	return h, nil
}

// Pick a fixed spelling that preserves both the cue family and field role.
// For example, a mine shift and a mine work order belong to the same
// family but must not turn into two reference columns.
func canonicalColumn(h anchor, f field) string {
	if h.sector == 0 {
		return guidance[f].title
	}
	family := library[h.sector-1].anchors[bits.TrailingZeros8(h.family)]
	for _, s := range strings.Split(family, "|") {
		if index.fields[normalized(s)] == f {
			return s
		}
	}
	return ""
}

// PlanColumns accepts only column names. The generated blank header always
// includes the three event keys, even when the source is not yet ready.
func PlanColumns(raw []byte) (ColumnPlan, error) {
	names, e := columnNames(raw)
	if e != nil {
		return ColumnPlan{}, e
	}
	var a analysis
	fields, e := a.header(names)
	if e == ErrFormat {
		return ColumnPlan{}, ErrColumns
	}
	if e != nil {
		return ColumnPlan{}, e
	}
	p, e := a.choose("auto", a.routes())
	plan := ColumnPlan{Ready: a.columns[reference] && a.columns[phase] && a.columns[sequence], Industry: "待核实"}
	if e == nil {
		plan.Industry = library[p.Sector-1].label
	} else if e != ErrWeak {
		return ColumnPlan{}, e
	}

	var bindings [fieldCount]anchor
	cues := a.heads
	for i, col := range fields {
		f := col.role
		g := guidance[f]
		x := ColumnUse{i + 1, g.role, g.use, g.needed}
		if f == industry && e == ErrWeak {
			x.Use = "填写受控行业以确认归属"
		}
		if h, ok := index.anchors[normalized(names[i])]; ok {
			if f == unused {
				x.Role = "行业线索"
				x.Use = "仅需列名"
			} else if canonicalColumn(h, unused) == "" {
				// If possible, represent the cue separately and retain
				// a generic field. An outbound reference must not be
				// relabelled as an inbound one by normalization.
				bindings[f] = h
				cues[h.sector-1] &^= h.family
			}
		}
		plan.Rows = append(plan.Rows, x)
	}
	// Fixed order avoids copying source layout or retaining several
	// aliases for one cue. Dual-purpose columns above already carry a cue.
	var header []string
	for d, mask := range cues {
		for i := range library[d].anchors {
			if mask&(1<<i) != 0 {
				header = append(header, canonicalColumn(anchor{uint8(d + 1), 1 << i}, unused))
			}
		}
	}
	for _, f := range []field{industry, partition, reference, phase, sequence, equipment, attachments, shift} {
		if guidance[f].needed || a.columns[f] {
			header = append(header, canonicalColumn(bindings[f], f))
		}
	}
	if len(header) > MaxColumns {
		return ColumnPlan{}, ErrInternal
	}
	for _, s := range header {
		if s == "" || strings.ContainsAny(s, ",\"\r\n") {
			return ColumnPlan{}, ErrInternal
		}
	}
	plan.Skeleton = strings.Join(header, ",") + "\n"
	return plan, nil
}
