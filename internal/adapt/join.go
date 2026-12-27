package adapt

import (
	"crypto/sha256"
	"errors"
	"strings"
)

var (
	ErrReference = errors.New("同一编号对应不同种类的单据，已停止合并。请按编号范围拆表或填写不同的匿名工单分区。确认是同一张单时，请统一编号列名")
	ErrPartition = errors.New("工单分区不完整。使用分区时请为每条有编号的记录填写同一工单内一致的匿名分区，最多 512 字节")
	ErrSite      = errors.New("同一工单编号下的站点信息不一致或过长。请核对是否跨站重号，按编号范围拆表或增加匿名的工单分区。真实跨站工单请先确认全表编号唯一，再仅保留站点列名")
)

// Exact placeholders only. Arbitrary text, zero, and leading zeros in a
// string remain distinct IDs. Unrecognized placeholders remain the data
// owner's responsibility, as does any prior renumbering or normalization.
func missingID(v string) bool {
	switch v {
	case "—", "–", "-", "--", "未填写", "未提供", "无编号", "暂无", "未知", "N/A", "n/a", "#N/A", "NULL", "null":
		return true
	}
	return false
}

// Only stable site keys are checked. Shifts, tasks, benches, picking waves,
// stations, departments and other changing fields must never define identity.
// These checks do not create cases or vote on the sector. They can only
// reject ambiguous joins. A value is optional even on a recognized column.
var siteKeys = func() map[string]uint8 {
	out := make(map[string]uint8)
	for i, group := range []string{
		"矿区|mine site|mine area", "矿区编号|mine id", "矿山|矿山名称", "矿井", "矿井编号",
		"仓库|warehouse", "仓库编号|warehouse id", "仓号",
		"车间|生产车间|factory floor", "车间编号|workshop id",
		"院区|hospital campus|hospital site", "院区编号",
		"来源站点编号|source site id", "所属站点|来源站点|source site",
	} {
		register(out, group, uint8(i+1))
	}
	return out
}()

// join is local to a single import. Only an explicit anonymous partition
// may extend the reference. Site fields never split a case by themselves.
// All local handles go away with the analysis, including rejection paths.
func (a *analysis) join(r record, fields []binding, values []string) (*observation, error) {
	p := r[partition]
	if p == "" {
		a.missingPartition = true
	}
	h := a.handles
	h.Reset()
	// Length-prefix the optional partition so that arbitrary separators
	// embedded in either identifier cannot collapse two different pairs.
	_, _ = h.Write([]byte{0, byte(len(p) >> 8), byte(len(p))})
	_, _ = h.Write([]byte(p))
	_, _ = h.Write([]byte(r[reference]))
	var id [sha256.Size]byte
	h.Sum(id[:0])
	o := a.cases[id]
	if o == nil {
		o = &observation{}
		a.cases[id] = o
	}
	for i, col := range fields {
		if col.role == reference {
			if o.kind != 0 && o.kind != col.kind {
				return nil, ErrReference
			}
			o.kind = col.kind
			continue
		}
		if col.site == 0 {
			continue
		}
		v := strings.TrimSpace(values[i])
		if v == "" {
			continue
		}
		if len(v) > 512 {
			return nil, ErrSite
		}
		h.Reset()
		_, _ = h.Write([]byte{1, col.site})
		_, _ = h.Write([]byte(v))
		var tag [sha256.Size]byte
		h.Sum(tag[:0])
		if o.sites == nil {
			o.sites = make(map[uint8][sha256.Size]byte)
		}
		if old, ok := o.sites[col.site]; ok && old != tag {
			return nil, ErrSite
		}
		o.sites[col.site] = tag
	}
	return o, nil
}
