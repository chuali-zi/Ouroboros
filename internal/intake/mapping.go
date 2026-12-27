package intake

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
)

// A codebook is private input. Its lifetime is one import. Never include it,
// source labels or a digest of those labels in a public artifact or error.
const (
	MaxMapping = 64 << 10
	maxCodes   = 256
	maxLabel   = 128
)

var (
	errProfile = errors.New("本机码表格式无效，请核对版本、字段、大小与重复项")
	errRoles   = errors.New("码表列不匹配。请按实际列名逐项对应闭单事件列，确认编号范围并移除多余列")
	errCodes   = errors.New("码表值无效。请核对可映射的类别、标准词、编码含义和数量上限")
	errUnknown = errors.New("存在未列入本机码表的编码，请逐项核对行业、设备、环节和班次")
)

type codebook struct {
	heads    []byte                       // private column names only, for the adapter's industry checks
	bySource map[string]string            // exact CSV header -> standard role
	tables   map[string]map[string]string // role -> source code -> canonical value
}

// Only objects and strings occur in this schema. Decode keys explicitly.
// Ordinary struct decoding would accept duplicates and case-folded names.
func object(raw []byte, limit int) (map[string]json.RawMessage, bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	items := make(map[string]json.RawMessage)
	for d.More() {
		t, err := d.Token()
		name, ok := t.(string)
		if err != nil || !ok || !textLabel(name) || len(items) >= limit || items[name] != nil {
			return nil, false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, false
		}
		items[name] = value
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') {
		return nil, false
	}
	_, err := d.Token()
	return items, len(items) > 0 && err == io.EOF
}

func textLabel(s string) bool {
	if s == "" || len(s) > maxLabel || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

func value(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil || !textLabel(s) {
		return ""
	}
	return s
}

var eventRoles = [...]string{"行业", "设备类型", "环节", "班次"}

func roleName(s string) bool {
	switch s {
	case "行业", "工单号", "设备类型", "环节", "事件序号", "事件时间", "工单分区", "附件数", "班次":
		return true
	}
	return false
}

func parseMapping(raw []byte) (*codebook, error) {
	if len(raw) > MaxMapping || !utf8.Valid(raw) {
		return nil, errProfile
	}
	doc, ok := object(raw, 4)
	if !ok || value(doc["schema"]) != "ouroboros-mapping-v1" {
		return nil, errProfile
	}
	for k := range doc {
		switch k {
		case "schema", "scope", "columns", "codes":
		default:
			return nil, errProfile
		}
	}
	cols, ok := object(doc["columns"], 8)
	if !ok {
		return nil, errRoles
	}
	scope := value(doc["scope"])
	_, partitioned := cols["工单分区"]
	if scope != "partitioned" && scope != "global" || partitioned != (scope == "partitioned") {
		return nil, errRoles
	}
	p := &codebook{bySource: make(map[string]string), tables: make(map[string]map[string]string)}
	for role, v := range cols {
		name := value(v)
		if reservedSource(name) {
			return nil, errReserved
		}
		if !roleName(role) || name == "" || p.bySource[name] != "" || roleName(name) && role != name {
			return nil, errRoles
		}
		p.bySource[name] = role
	}
	spec, present := doc["codes"]
	if !present {
		return p, nil
	}
	tables, ok := object(spec, len(eventRoles))
	if !ok {
		return nil, errCodes
	}
	left := maxCodes
	for _, role := range eventRoles {
		raw, exists := tables[role]
		if !exists {
			continue
		}
		table, ok := object(raw, left)
		if !ok || cols[role] == nil {
			return nil, errCodes
		}
		left -= len(table)
		codes := make(map[string]string, len(table))
		for source, b := range table {
			target := value(b)
			if !validCode(role, source, target) {
				return nil, errCodes
			}
			codes[source] = target
		}
		p.tables[role] = codes
	}
	if len(p.tables) != len(tables) {
		return nil, errCodes
	}
	return p, nil
}

// Permit explicit aliases, but never reinterpret a known closed-event
// category, even when that category came from a different business sector.
func validCode(role, source, target string) bool {
	if target == "" || missing(source) {
		return false
	}
	var domain string
	var exists, known, compatible bool
	check := func(kind, group, industry string) {
		right := kind == role && label(group) == target
		if right {
			exists = true
			domain = industry
		}
		if matches(group, source) {
			known = true
			compatible = compatible || right
		}
	}
	for _, d := range sectors {
		check("行业", d.name, label(d.name))
		for _, token := range d.objects {
			check("设备类型", token, label(d.name))
		}
		for _, token := range d.stages {
			check("环节", token, label(d.name))
		}
	}
	for _, token := range []string{"早班", "中班", "夜班"} {
		check("班次", token, "")
	}
	if !exists || known {
		return exists && compatible
	}
	if domain == "" {
		return true // no industry-specific shift labels
	}
	// The general adapter also knows full industry names and strong
	// equipment/step clues outside the small closed-event vocabulary.
	// Compare the declared destination against one source term, without
	// constructing an order or passing any identifiers. An opaque industry
	// code is expected to be unknown before translation.
	probe, err := json.Marshal([]map[string]string{{role: source}})
	if err != nil {
		return false
	}
	defer clear(probe)
	_, err = adapt.AnalyzeAll(probe, domain)
	return err == nil || role == "行业" && err == adapt.ErrUnsupported
}

// Names are matched as complete strings so order can change. Silence is not
// approval for an extra column, a renamed identifier or a dropped partition.
func (p *codebook) bind(names []string) (columns, error) {
	if len(names) != len(p.bySource) {
		return nil, errRoles
	}
	roles := make([]string, len(names))
	for i, name := range names {
		roles[i] = p.bySource[name]
	}
	c, err := header(roles)
	if err != nil {
		return nil, errRoles
	}
	// Apply the common field preflight to the original names as well.
	// Do not silently turn a known business key or site cue into another
	// role when a user swaps two labels in their map.
	p.heads, err = json.Marshal(map[string][]string{"columns": names})
	if err != nil {
		return nil, errRoles
	}
	plan, err := adapt.PlanColumns(p.heads)
	if err != nil || len(plan.Rows) != len(roles) {
		return nil, errRoles
	}
	for i, col := range plan.Rows {
		role := roles[i]
		switch col.Role {
		case "其他":
			continue
		case "工单编号":
			if role == "工单号" {
				continue
			}
		case "环节序号":
			if role == "事件序号" {
				continue
			}
		default:
			if col.Role == role {
				continue
			}
		}
		return nil, errRoles
	}
	return c, nil
}

func (p *codebook) checkIndustry(d *sector) error {
	_, err := adapt.AnalyzeAll(p.heads, label(d.name))
	if err == adapt.ErrWeak {
		return nil // no header hint is normal with opaque enterprise codes
	}
	return err
}

func (p *codebook) apply(c columns, row []string) error {
	for _, role := range eventRoles {
		table := p.tables[role]
		if table == nil {
			continue
		}
		i := c[role] - 1
		if row[i] == "" {
			continue // required fields and optional blanks are checked by batch.add
		}
		mapped, ok := table[row[i]]
		if !ok {
			return fmt.Errorf("%w。第 %d 列（%s）", errUnknown, i+1, role)
		}
		row[i] = mapped
	}
	return nil
}
