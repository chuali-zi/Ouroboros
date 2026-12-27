package intake

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
)

var sideFields = [][]string{
	{"姓名", "员工姓名", "值班员工", "值班人员", "联系人", "经办人", "操作人", "负责人", "审核人"},
	{"电话", "联系电话", "手机", "手机号", "手机号码", "邮箱", "电子邮箱"},
	{"备注", "工单备注", "内部备注"},
}

func addSide(t testing.TB, src []byte, index int, name, cell string) []byte {
	t.Helper()
	r, err := csv.NewReader(bytes.NewReader(src)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	index %= len(r[0]) + 1
	for i := range r {
		v := cell
		if i == 0 {
			v = name
		}
		r[i] = slices.Insert(r[i], index, v)
	}
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	if e := w.WriteAll(r); e != nil {
		t.Fatal(e)
	}
	return b.Bytes()
}

func TestMinimizeLiteralAndPosition(t *testing.T) {
	clean := []byte(fixture(t, "sequence"))
	want, _, err := Events(clean)
	if err != nil {
		t.Fatal(err)
	}
	for i, names := range sideFields {
		for j, name := range names {
			for _, withMap := range []bool{false, true} {
				src, book := clean, []byte(nil)
				if withMap {
					src, book = []byte(fixture(t, "codes")), sampleBook(t)
				}
				raw := addSide(t, src, i+j, name, "LOCAL-ONLY,\n=示例\"请勿携带\"")
				if _, m, e := Prepare(raw, book, false); e == nil || m != nil {
					t.Fatal("unexpected default", name)
				}
				saved := bytes.Clone(raw)
				h, m, e := Prepare(raw, book, true)
				if e != nil || h == nil || m == nil || *m != (Minimization{People: i == 0, Contact: i == 1, Notes: i == 2, LocalKeys: true}) || !bytes.Equal(saved, raw) {
					t.Fatal(name, e, m)
				}
				got, q, e := h.Analyze()
				if e != nil || q != (Quality{}) || !slices.Equal(got, want) {
					t.Fatal("trimmed projection differs", e)
				}
				if _, m, e = Prepare(addSide(t, raw, 3, name, ""), book, true); e == nil || m != nil {
					t.Fatal("duplicate discarded label", name)
				}
			}
		}
	}
	if _, m, e := Prepare(clean, nil, true); e != nil || m == nil || *m != (Minimization{LocalKeys: true}) {
		t.Fatal("no extras", m, e)
	}
}

func TestDiscardStillEnforcesSourceBounds(t *testing.T) {
	raw := []byte(fixture(t, "twelve"))
	for _, c := range []struct {
		cell string
		err  error
	}{
		{"", nil}, {strings.Repeat("a", adapt.MaxCell), nil}, {strings.Repeat("a", adapt.MaxCell+1), adapt.ErrLimit},
		{"LOCAL\x00PRIVATE", errCSV}, {string([]byte{0xfe}), errCSV}, {strings.Repeat("a", 24000), adapt.ErrLimit},
	} {
		h, m, e := Prepare(addSide(t, raw, 0, "备注", c.cell), nil, true)
		if !errors.Is(e, c.err) || (h == nil) != (e != nil) || (m == nil) != (e != nil) {
			t.Fatal(len(c.cell), e)
		}
	}
	for _, modified := range [][]byte{
		bytes.Replace(raw, []byte("DEMO-01"), []byte("NaN"), 1),
		bytes.Replace(raw, []byte("排水复核"), []byte("运输交接"), 1),
		bytes.Replace(raw, []byte("夜班"), []byte("PRIVATE"), 1),
		bytes.Replace(raw, []byte("矿业"), []byte("仓储"), 1),
	} {
		if h, m, e := Prepare(addSide(t, modified, 4, "联系电话", "PRIVATE"), nil, true); h != nil || m != nil || e == nil || strings.Contains(e.Error(), "PRIVATE") {
			t.Fatal(e)
		}
	}
}

func TestReservedSourcesNeverBecomeRoles(t *testing.T) {
	names := []string{"地址", "详细地址", "客户手机号", "客户地址", "联系电话1", "站点", "来源站点编号", "所属站点", "来源站点",
		"站点号", "站点编码", "来源站点编码", "站点代码", "来源站点ID", "所属站点编号", "矿区编号", "仓库编号", "车间编号", "院区编号",
		"矿山名称", "source site id", "MINESITE", "sOuRcE_sItE.ID", "e-mail", "EＭＡＩＬ", "姓_名", "姓 名", "手－机号", "工号", "ＡＰＩ.Key"}
	for _, list := range sideFields {
		names = append(names, list...)
	}
	raw, book := []byte(fixture(t, "codes")), sampleBook(t)
	for _, name := range names {
		for _, role := range []string{"单据流水", "编码域", "动作码", "资产组", "排班码"} {
			source := bytes.ReplaceAll(raw, []byte(role), []byte(name))
			profile := bytes.ReplaceAll(book, []byte(role), []byte(name))
			for _, mini := range []bool{false, true} {
				if h, m, e := Prepare(source, profile, mini); h != nil || m != nil || e == nil {
					t.Fatal("reserved source accepted", name, role)
				}
			}
		}
		var m Minimization
		if !m.remove(name) {
			if h, r, e := Prepare(addSide(t, raw, 0, name, "LOCAL"), book, true); h != nil || r != nil || e == nil {
				t.Fatal("unexpected automatic removal", name)
			}
		}
	}
}

func TestMinimizedMappingDiagnostics(t *testing.T) {
	raw := bytes.ReplaceAll([]byte(fixture(t, "codes")), []byte("B32"), []byte("LOCAL-ONLY"))
	for i := 0; i <= 8; i++ {
		if h, m, e := Prepare(addSide(t, raw, i, "备注", "PRIVATE"), sampleBook(t), true); h != nil || m != nil || e != errUnknown {
			t.Fatal("exposed original column position or code", i, e)
		}
	}
}

func TestHistoryKeepsOnlyControlledEvidence(t *testing.T) {
	for _, name := range []string{"private", "time", "sequence", "codes"} {
		var book []byte
		if name == "codes" {
			book = sampleBook(t)
		}
		src := []byte(fixture(t, name))
		h, m, e := Prepare(src, book, true)
		if e != nil || m == nil || h == nil {
			t.Fatal(name, e)
		}
		clear(src)
		clear(book)
		if name == "private" && *m != (Minimization{true, true, true, true}) {
			t.Fatal(m)
		}
		if name == "private" && len(h.batch.orders) != 12 || name != "private" && len(h.batch.orders) != 3 {
			t.Fatal("partition collapse")
		}
		for k, o := range h.batch.orders {
			num, e := strconv.Atoi(k.id)
			if e != nil || num < 1 || num > len(h.batch.orders) || k.partition != "" {
				t.Fatal("retained input key")
			}
			if canonical(h.batch.domain.objects, o.object) != o.object {
				t.Fatal("unknown asset")
			}
			for i, v := range o.events {
				if !v.at.IsZero() || v.ordinal != uint64(i+1) || canonical(h.batch.domain.stages, v.stage) != v.stage ||
					!slices.Contains([]string{"", "0", "8", "13"}, v.load) || !slices.Contains([]string{"", "早班", "中班", "夜班"}, v.shift) {
					t.Fatal("non-categorical evidence")
				}
			}
		}
		data, err := json.Marshal(h)
		if err != nil || string(data) != "{}" {
			t.Fatal("history should not expose orders")
		}
		items, _, e := h.Analyze()
		if e != nil {
			t.Fatal(e)
		}
		var wg sync.WaitGroup
		for i := 0; i < 3; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ok, err := h.CheckRemovals(func(a []adapt.Template, err error) error { return err })
				if err != nil || !ok {
					t.Error("check", err)
				}
				got, _, err := h.Analyze()
				if err != nil || !slices.Equal(items, got) {
					t.Error("history mutated", err)
				}
			}()
		}
		wg.Wait()
	}
	for _, h := range []*History{nil, {}} {
		if _, _, e := h.Analyze(); e == nil {
			t.Fatal("no evidence")
		}
		if _, e := h.CheckRemovals(nil); e == nil {
			t.Fatal("empty check")
		}
	}
}

// For any untrusted value of an authorized side column, the only allowed
// outcomes are a bounded rejection or exactly the original full analysis.
func FuzzMinimize(f *testing.F) {
	for i, x := range []string{"", "a,\r\nb", "\"quoted\"", "演练备注", "=1+1", "\u0000", "json: [1,2]"} {
		f.Add(uint8(i), x)
	}
	const head = "行业,工单号,设备类型,环节,事件序号,附件数,班次\n"
	var b strings.Builder
	b.WriteString(head)
	for i := 0; i < 4; i++ {
		for j, step := range []string{"收货登记", "装箱复核", "发运交接"} {
			fmt.Fprintf(&b, "仓储,REF-%d,周转箱组,%s,%d,1,中班\n", i, step, j+1)
		}
	}
	raw := []byte(b.String())
	want, q, e := Events(raw)
	if e != nil || q != (Quality{}) {
		f.Fatal(e)
	}
	f.Fuzz(func(t *testing.T, i uint8, value string) {
		if len(value) > adapt.MaxCell+1 {
			return
		}
		j := int(i) % 3
		group := sideFields[j]
		data := addSide(t, raw, int(i), group[int(i)%len(group)], value)
		h, m, err := Prepare(data, nil, true)
		if err != nil {
			if (err != errCSV && err != adapt.ErrLimit) || h != nil || m != nil {
				t.Fatal(err)
			}
			return
		}
		got, quality, err := h.Analyze()
		if err != nil || !slices.Equal(want, got) || quality != q || m == nil || *m != (Minimization{j == 0, j == 1, j == 2, true}) {
			t.Fatal("unexpected projection")
		}
	})
}
