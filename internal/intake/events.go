// Package intake accepts one narrow, local CSV of closed orders. It never
// authorizes an update or returns the input table, identifiers or order keys.
package intake

import (
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"slices"
	"strconv"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
)

// Quality is batch-local. Each flag means at least one order lacked a
// usable value or contained multiple distinct categories for this field.
type Quality struct {
	MissingLoad  bool `json:"missing_load"`
	MissingShift bool `json:"missing_shift"`
}

var (
	errCSV       = errors.New("请提供含表头和闭单事件的等宽 UTF-8 CSV")
	errColumns   = errors.New("事件表列名不符、缺失或重复。只允许标准事件列，事件时间与事件序号须二选一")
	errID        = errors.New("工单号缺失或不规范，请保留来源内唯一的匿名编号")
	errPartition = errors.New("工单分区不规范。采用分区时须逐行填写匿名分区")
	errCategory  = errors.New("行业、设备或环节缺失或不在本行业的事件词表内")
	errObject    = errors.New("同一工单的设备类别不一致，请核对工单分区与编号")
	errOrder     = errors.New("事件排序无效或同单顺序并列。请提供正整数序号或带明确时区的时间")
	errHistory   = errors.New("工单步骤重复或未闭合。请导出完整的单次闭单历史")
	errOptional  = errors.New("附件数或班次不符合事件表格式。无值时请留空")
)

type columns map[string]int

func header(names []string) (columns, error) {
	c := make(columns, len(names))
	for i, name := range names {
		if !roleName(name) {
			return nil, errColumns
		}
		if c[name] != 0 {
			return nil, errColumns
		}
		c[name] = i + 1
	}
	if c["行业"] == 0 || c["工单号"] == 0 || c["设备类型"] == 0 || c["环节"] == 0 || (c["事件时间"] == 0) == (c["事件序号"] == 0) {
		return nil, errColumns
	}
	return c, nil
}

// Bound the CSV decoder's per-record field index before it allocates it.
// Quoted values are still validated by encoding/csv, including escaped quotes.
func bound(raw []byte) error {
	if len(raw) > adapt.MaxBytes {
		return adapt.ErrLimit
	}
	if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) != -1 {
		return errCSV
	}
	quoted, width := false, 1
	for _, b := range raw {
		switch b {
		case '"':
			quoted = !quoted
		case ',':
			if !quoted {
				width++
				if width > adapt.MaxColumns {
					return adapt.ErrLimit
				}
			}
		case '\n':
			if !quoted {
				width = 1
			}
		}
	}
	return nil
}

type key struct{ partition, id string }
type order struct {
	object string
	events []event
}
type batch struct {
	domain *sector
	orders map[key]*order
}

func (b *batch) add(c columns, row []string) error {
	get := func(name string) string {
		if index := c[name]; index != 0 {
			return row[index-1]
		}
		return ""
	}
	for _, cell := range row {
		if len(cell) > adapt.MaxCell {
			return adapt.ErrLimit
		}
	}
	k := key{get("工单分区"), get("工单号")}
	if !identifier(k.id) {
		return errID
	}
	if c["工单分区"] != 0 && !identifier(k.partition) {
		return errPartition
	}
	d := industry(get("行业"))
	if d == nil {
		return errCategory
	}
	if b.domain != nil && d != b.domain {
		return adapt.ErrMixed
	}
	b.domain = d
	object := canonical(d.objects, get("设备类型"))
	e := event{stage: canonical(d.stages, get("环节")), shift: get("班次")}
	if object == "" || e.stage == "" {
		return errCategory
	}
	if !compatible(e.stage, object) {
		return adapt.ErrConflict
	}
	var ok bool
	if e.load, ok = loadBin(get("附件数")); !ok {
		return errOptional
	}
	switch e.shift {
	case "", "早班", "中班", "夜班":
	default:
		return errOptional
	}
	if c["事件时间"] != 0 {
		if e.at, ok = instant(get("事件时间")); !ok {
			return errOrder
		}
	} else {
		v := get("事件序号")
		n, err := strconv.ParseUint(v, 10, 64)
		if len(v) > 20 || err != nil || n == 0 {
			return errOrder
		}
		e.ordinal = n
	}
	o := b.orders[k]
	if o == nil {
		o = &order{object: object}
		b.orders[k] = o
	}
	if object != o.object {
		return errObject
	}
	if len(o.events) >= len(d.stages) {
		return errHistory
	}
	o.events = append(o.events, e)
	return nil
}

func (o *order) check(stages []string, q *Quality) error {
	events := o.events
	slices.SortFunc(events, compare)
	// Never use the input order as a tiebreaker, even at the endpoints.
	for i := 1; i < len(events); i++ {
		if compare(events[i-1], events[i]) == 0 {
			return errOrder
		}
	}
	if len(events) < 3 || events[0].stage != label(stages[0]) || events[len(events)-1].stage != label(stages[len(stages)-1]) {
		return errHistory
	}
	var load, shift string
	seen := make(map[string]bool, len(events))
	for _, e := range events {
		if seen[e.stage] {
			return errHistory
		}
		seen[e.stage] = true
		if e.load != "" {
			if load != "" && load != e.load {
				q.MissingLoad = true
			}
			load = e.load
		}
		if e.shift != "" {
			if shift != "" && shift != e.shift {
				q.MissingShift = true
			}
			shift = e.shift
		}
	}
	q.MissingLoad = q.MissingLoad || load == ""
	q.MissingShift = q.MissingShift || shift == ""
	return nil
}

func (b *batch) validate() (Quality, error) {
	var q Quality
	for _, o := range b.orders {
		if err := o.check(b.domain.stages, &q); err != nil {
			return Quality{}, err
		}
	}
	return q, nil
}

// project is only called after validation. Its output depends on the
// multiset of ordered, canonical events and their partition into orders.
// Identifiers and clock values have no influence beyond that partition and order.
func (b *batch) project() ([]adapt.Template, error) {
	var normalized bytes.Buffer
	defer func() { clear(normalized.Bytes()) }()
	normalized.WriteString("行业,工单号,设备类型,环节,序号,附件数,班次\n")
	w := csv.NewWriter(&normalized)
	// These ephemeral integers represent the full (partition, id) tuple.
	// Their assignment order cannot become business evidence or a seed.
	number := 0
	for _, o := range b.orders {
		number++
		id := strconv.Itoa(number)
		for i, e := range o.events {
			if err := w.Write([]string{label(b.domain.name), id, o.object, e.stage, strconv.Itoa(i + 1), e.load, e.shift}); err != nil {
				return nil, adapt.ErrInternal
			}
		}
	}
	w.Flush()
	if w.Error() != nil {
		return nil, adapt.ErrInternal
	}
	return adapt.AnalyzeAll(normalized.Bytes(), "auto")
}

// Events validates every order before using the common adapter's support,
// grouping and privacy rules. The caller owns raw and controls its lifetime.
func Events(raw []byte) ([]adapt.Template, Quality, error) {
	return events(raw, nil)
}

// MappedEvents translates declared labels in memory. Nothing outside this
// package can request the intermediate rows or private lookup tables.
func MappedEvents(raw, profile []byte) ([]adapt.Template, Quality, error) {
	mapping, err := parseMapping(profile)
	if err != nil {
		return nil, Quality{}, err
	}
	defer func() { clear(mapping.heads) }()
	return events(raw, mapping)
}

func events(raw []byte, mapping *codebook) ([]adapt.Template, Quality, error) {
	b, err := readBatch(raw, mapping)
	if err != nil {
		return nil, Quality{}, err
	}
	q, err := b.validate()
	if err != nil {
		return nil, Quality{}, err
	}
	templates, err := b.project()
	if err != nil {
		return nil, Quality{}, err
	}
	return templates, q, nil
}

func readBatch(raw []byte, mapping *codebook) (*batch, error) {
	if err := bound(raw); err != nil {
		return nil, err
	}
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})))
	r.ReuseRecord = true
	names, err := r.Read()
	if err != nil {
		return nil, errCSV
	}
	var c columns
	if mapping == nil {
		c, err = header(names)
	} else {
		c, err = mapping.bind(names)
	}
	if err != nil {
		return nil, err
	}
	b := batch{orders: make(map[key]*order)}
	for count := 0; ; count++ {
		row, err := r.Read()
		if err == io.EOF {
			if count == 0 {
				return nil, errCSV
			}
			if mapping != nil {
				if err := mapping.checkIndustry(b.domain); err != nil {
					return nil, err
				}
			}
			return &b, nil
		}
		if err != nil {
			return nil, errCSV
		}
		if count >= adapt.MaxRows {
			return nil, adapt.ErrLimit
		}
		if mapping != nil {
			if err := mapping.apply(c, row); err != nil {
				return nil, err
			}
		}
		if err := b.add(c, row); err != nil {
			return nil, err
		}
	}
}
