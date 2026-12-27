package intake

import (
	"errors"
	"strings"
	"unicode"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
)

// Minimization reports only the presence of approved column families.
// It does not assert that a column had a value, that a person was present,
// or that the remaining input or the generated artifacts are anonymous.
type Minimization struct {
	People    bool `json:"people"`
	Contact   bool `json:"contact"`
	Notes     bool `json:"notes"`
	LocalKeys bool `json:"local_keys"`
}

// Exact public spellings only. No inferred private roles, regexes on values,
// or removal by substring. In particular, addresses and site cues may be
// essential to the uniqueness of an order number and are never stripped.
func (m *Minimization) remove(name string) bool {
	switch name {
	case "姓名", "员工姓名", "值班员工", "值班人员", "联系人", "经办人", "操作人", "负责人", "审核人":
		m.People = true
	case "电话", "联系电话", "手机", "手机号", "手机号码", "邮箱", "电子邮箱":
		m.Contact = true
	case "备注", "工单备注", "内部备注":
		m.Notes = true
	default:
		return false
	}
	return true
}

// Fold only to reject confusing source roles in a codebook. Never use
// the folded spelling to accept a match, remove a column or join orders.
func reservedSource(name string) bool {
	folded := strings.Map(func(r rune) rune {
		if r >= '！' && r <= '～' {
			r -= 0xfee0
		}
		if unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Pd, r) || r == '_' || r == '.' || r == '·' {
			return -1
		}
		return unicode.ToLower(r)
	}, name)
	// A suffix such as “客户手机号” or a numbered contact field is
	// also unsuitable for a business key. Such variants are refused, not
	// automatically removed. Opaque custom names need human review.
	plain := strings.TrimRight(folded, "0123456789")
	var m Minimization
	if m.remove(plain) {
		return true
	}
	for _, suffix := range []string{"姓名", "电话", "手机", "手机号", "手机号码", "邮箱", "邮箱地址", "地址", "住址", "联系方式", "联系人", "备注", "工号", "身份证号", "证件号码"} {
		if strings.HasSuffix(plain, suffix) {
			return true
		}
	}
	// Cover stable location labels also recognized by the adapter,
	// including common source-site variants. A private partition must
	// be declared separately rather than inferred from these columns.
	switch plain {
	case "矿区", "minesite", "minearea", "矿区编号", "mineid", "矿山", "矿山名称", "矿井", "矿井编号",
		"仓库", "warehouse", "仓库编号", "warehouseid", "仓号", "车间", "生产车间", "factoryfloor", "车间编号", "workshopid",
		"院区", "hospitalcampus", "hospitalsite", "院区编号", "工作地点", "站点号", "站点编码", "站点代码", "站点id",
		"来源站点号", "来源站点编码", "来源站点代码", "来源站点id", "来源站点标识", "所属站点编码", "所属站点编号",
		"sitecode", "sourcenodeid", "sourcesitecode", "sourcesitename":
		return true
	case "地址", "详细地址", "联系地址", "家庭住址", "住址", "邮箱地址", "姓名拼音",
		"工号", "员工编号", "员工号", "身份证", "身份证号", "证件号", "证件号码", "密码", "口令", "密钥", "令牌",
		"来源站点", "站点", "所属站点", "来源站点编号", "站点编号", "站点名称", "来源站点名称",
		"name", "fullname", "employeename", "employeeid", "staffname", "contact", "contactname", "contactperson",
		"mail", "email", "emailaddress", "phone", "phonenumber", "telephone", "contactphone", "mobile", "mobilenumber",
		"note", "notes", "remark", "remarks", "comment", "comments", "address", "streetaddress", "homeaddress",
		"password", "secret", "apikey", "token", "site", "siteid", "sitename", "sourcesite", "sourcesiteid":
		return true
	}
	return false
}

var errReserved = errors.New("码表将受保护列或站点列用作业务字段。请改用专用的匿名编号、分区和业务编码")

// Build a projection in header order. Only the explicitly listed columns
// can disappear. The residual header still has to pass the strict contract.
func (m *Minimization) selectColumns(names []string) ([]int, error) {
	seen := make(map[string]bool, len(names))
	keep := make([]int, 0, len(names))
	for i, name := range names {
		if len(name) > adapt.MaxCell {
			return nil, adapt.ErrLimit
		}
		if name == "" || seen[name] {
			return nil, errColumns
		}
		seen[name] = true
		if !m.remove(name) {
			keep = append(keep, i)
		}
	}
	return keep, nil
}

// Apply before mapping. Bounds and CSV integrity still cover ignored cells.
// CSV fields share a backing string. The batch copies retained identity
// tuples and stores only controlled constants for all other text fields.
func selected(row []string, keep []int) ([]string, error) {
	for _, cell := range row {
		if len(cell) > adapt.MaxCell {
			return nil, adapt.ErrLimit
		}
	}
	for i, j := range keep {
		row[i] = row[j]
	}
	clear(row[len(keep):])
	return row[:len(keep)], nil
}
