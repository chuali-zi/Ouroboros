package adapt

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	MaxBytes   = 1 << 20
	MaxRows    = 4096
	MaxColumns = 64
	MaxCell    = 16 << 10
)

var (
	ErrLimit       = errors.New("样本超出上限。请提供 1 MiB 内、最多 4096 条记录和 64 列的业务样本")
	ErrFormat      = errors.New("无法读取样本。请使用 UTF-8 CSV 表格、扁平 JSON 数组或仅含 columns 的字段列表，检查重复列和行宽")
	ErrMixed       = errors.New("出现多个行业的证据，已停止生成。请按单一业务域拆分样本")
	ErrWeak        = errors.New("行业证据不足。请提供两个不同类别的行业字段，或在确认业务归属后手动选择行业")
	ErrUnsupported = errors.New("行业列里有未支持的类别，已停止生成。请复核行业范围")
	ErrOption      = errors.New("行业或变体参数无效")
	ErrInternal    = errors.New("未通过内部一致性核验，没有生成场景")
)

// An input table is consumed on the caller's machine. Keys, dropped cells and
// parser errors must never be used in a diagnostic, generated scene or seed.
type record [fieldCount]string

type binding struct {
	role field
	site uint8
	kind uint8
}

func (a *analysis) header(raw []string) ([]binding, error) {
	if len(raw) < 1 {
		return nil, ErrFormat
	}
	if len(raw) > MaxColumns {
		return nil, ErrLimit
	}
	seen := map[string]bool{}
	var assigned [fieldCount]bool
	fields := make([]binding, len(raw))
	for i, x := range raw {
		if len(x) > 256 {
			return nil, ErrLimit
		}
		k := normalized(x)
		if k == "" || seen[k] || strings.ContainsAny(k, "\n\r\x00") {
			return nil, ErrFormat
		}
		seen[k] = true
		if hint, ok := index.anchors[k]; ok {
			a.heads[hint.sector-1] |= hint.family
		}
		fields[i].site = siteKeys[k]
		f := index.fields[k]
		if f == unused {
			continue
		}
		if assigned[f] {
			return nil, ErrFormat
		}
		assigned[f] = true
		if f == reference {
			fields[i].kind = index.kinds[k]
			if fields[i].kind == 0 {
				return nil, ErrInternal
			}
		}
		fields[i].role = f
		a.columns[f] = true
	}
	return fields, nil
}

func (a *analysis) row(fields []binding, values []string) error {
	a.rows++
	if a.rows > MaxRows {
		return ErrLimit
	}
	if len(values) != len(fields) {
		return ErrFormat
	}
	var safe record
	for i, col := range fields {
		f := col.role
		v := values[i]
		if len(v) > MaxCell {
			return ErrLimit
		}
		// encoding/json replaces unpaired surrogate escapes with U+FFFD.
		// Never use that lossy decoding to merge distinct identifiers.
		if (f == reference || f == partition || col.site != 0) && strings.ContainsRune(v, utf8.RuneError) {
			return ErrFormat
		}
		if f == unused {
			continue
		}
		if f == partition && len(v) > 512 {
			return ErrPartition
		}
		if len(v) > 512 && f != industry {
			// Long text in a nominal category or identifier column cannot
			// become part of a learned value. Never truncate and match a prefix.
			// Preserve the fact that a nonblank object was unrecognized.
			if f == equipment && strings.TrimSpace(v) != "" {
				safe[f] = "\x00" // disallowed in input, absent from every catalog
			}
			continue
		}
		safe[f] = strings.TrimSpace(v)
		if (f == reference || f == partition) && missingID(safe[f]) {
			safe[f] = ""
		}
	}
	return a.observe(safe, fields, values)
}

func (a *analysis) csv(data []byte) error {
	// Preflight delimiters before encoding/csv could allocate a field
	// index for every byte of a comma-only input. An escaped quote toggles
	// twice. The standard decoder still validates all quoting and widths.
	quoted, columns := false, 1
	for _, c := range data {
		switch c {
		case '"':
			quoted = !quoted
		case ',':
			if !quoted {
				columns++
				if columns > MaxColumns {
					return ErrLimit
				}
			}
		case '\n':
			if !quoted {
				columns = 1
			}
		}
	}
	r := csv.NewReader(bytes.NewReader(data))
	r.ReuseRecord = true
	h, e := r.Read()
	if e != nil {
		return ErrFormat
	}
	cols, e := a.header(h)
	if e != nil {
		return e
	}
	for {
		row, e := r.Read()
		if e == io.EOF {
			return nil
		}
		if e != nil {
			return ErrFormat
		}
		if e = a.row(cols, row); e != nil {
			return e
		}
	}
}

func delim(d *json.Decoder, expected rune) bool {
	v, e := d.Token()
	return e == nil && v == json.Delim(expected)
}

func (a *analysis) schema(d *json.Decoder) error {
	key, e := d.Token()
	if e != nil || key != "columns" || !delim(d, '[') {
		return ErrFormat
	}
	var names []string
	for d.More() {
		t, e := d.Token()
		s, ok := t.(string)
		if e != nil || !ok {
			return ErrFormat
		}
		names = append(names, s)
		if len(names) > MaxColumns {
			return ErrLimit
		}
	}
	if !delim(d, ']') || !delim(d, '}') {
		return ErrFormat
	}
	_, e = a.header(names)
	return e
}

func (a *analysis) objects(d *json.Decoder) error {
	for d.More() {
		if !delim(d, '{') {
			return ErrFormat
		}
		var headers, values []string
		for d.More() {
			name, e := d.Token()
			k, ok := name.(string)
			if e != nil || !ok {
				return ErrFormat
			}
			token, e := d.Token()
			if e != nil {
				return ErrFormat
			}
			var value string
			switch x := token.(type) {
			case string:
				value = x
			case json.Number:
				value = x.String()
				// Preserve integer precision. Alternative JSON number
				// representations must not turn one order into many.
				if role := index.fields[normalized(k)]; (role == reference || role == partition || siteKeys[normalized(k)] != 0) && strings.ContainsAny(value, "-.eE") {
					return ErrFormat
				}
			case bool:
				if siteKeys[normalized(k)] != 0 {
					return ErrFormat
				}
				switch index.fields[normalized(k)] {
				case industry:
					return ErrUnsupported
				case reference, partition:
					return ErrFormat
				}
			case nil:
			default:
				return ErrFormat
			}
			headers = append(headers, k)
			values = append(values, value)
			if len(headers) > MaxColumns {
				return ErrLimit
			}
		}
		if !delim(d, '}') {
			return ErrFormat
		}
		cols, e := a.header(headers)
		if e != nil {
			return e
		}
		if e = a.row(cols, values); e != nil {
			return e
		}
	}
	if !delim(d, ']') || a.rows == 0 {
		return ErrFormat
	}
	return nil
}

func (a *analysis) read(raw []byte) error {
	if len(raw) > MaxBytes {
		return ErrLimit
	}
	if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return ErrFormat
	}
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}))
	if len(raw) == 0 {
		return ErrFormat
	}
	if raw[0] != '{' && raw[0] != '[' {
		return a.csv(raw)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	t, e := d.Token()
	if e != nil {
		return ErrFormat
	}
	switch t {
	case json.Delim('{'):
		e = a.schema(d)
	case json.Delim('['):
		e = a.objects(d)
	default:
		return ErrFormat
	}
	if e != nil {
		return e
	}
	if _, e = d.Token(); e != io.EOF {
		return ErrFormat
	}
	return nil
}
