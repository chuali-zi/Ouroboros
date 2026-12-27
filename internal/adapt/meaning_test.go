package adapt

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Aliases can be interleaved across objects. Different document types are
// not aliases, even inside a single warehouse with exact row numbers.
func TestReferenceKindsAcrossRows(t *testing.T) {
	var rows []map[string]any
	for i := 1; i <= 3; i++ {
		for j, phase := range []string{"收货", "拣货", "发货"} {
			key := "入库单号"
			if j > 0 {
				key = "出库单号"
			}
			rows = append(rows, map[string]any{"仓库": "LOCAL-SITE", key: i, "环节": phase, "序号": j + 1})
		}
	}
	analyze := func(rows []map[string]any, sector string) (Template, error) {
		raw, e := json.Marshal(rows)
		if e != nil {
			t.Fatal(e)
		}
		return Analyze(raw, sector)
	}
	for _, sector := range []string{"auto", "logistics", "mining"} {
		for _, r := range rows {
			r["工单分区"] = "LOCAL-SHARED"
		}
		for i := 0; i < 2; i++ {
			if v, e := analyze(rows, sector); e != ErrReference || v != (Template{}) || strings.Contains(e.Error(), "LOCAL-") {
				t.Fatal("joined two kinds", e)
			}
			slices.Reverse(rows)
			for _, r := range rows {
				delete(r, "工单分区")
			}
		}
	}
	for _, r := range rows {
		r["工单分区"] = "LOCAL-A"
		if _, ok := r["出库单号"]; ok {
			r["工单分区"] = "LOCAL-B"
		}
	}
	a, e := analyze(rows, "auto")
	if e != nil || a.values.Stages != (route{}) {
		t.Fatalf("incomplete orders became a full path: %v", e)
	}
	for _, r := range rows {
		if i, ok := r["出库单号"]; ok {
			r["出库单号"] = i.(int) + 3
		}
		delete(r, "工单分区")
	}
	if b, e := analyze(rows, "auto"); e != nil || b != a {
		t.Fatal("global IDs differ", e)
	}
	for i, r := range rows {
		delete(r, "入库单号")
		delete(r, "出库单号")
		r[[]string{"工单号", "work_order_id", "工单编号"}[i%3]] = i/3 + 1
		r["行业"] = "仓储物流"
	}
	if v, e := analyze(rows, "auto"); e != nil || v.values.Stages != (route{1, 3, 5}) {
		t.Fatalf("did not join aliases: %#v %v", v, e)
	}
}
func TestReferenceKindsExhaustive(t *testing.T) {
	// These checks exercise all declared synonym pairs, including mixed
	// Chinese and English spellings, in both directions. No user columns
	// or site names are disclosed in a refusal.
	for i, group := range references {
		for _, first := range strings.Split(group, "|") {
			for j, other := range references {
				for _, second := range strings.Split(other, "|") {
					raw := []byte(fmt.Sprintf(`[{"%s":9},{"%s":" 9 "}]`, first, second))
					a := analysis{}
					// Use the public analysis path. Equal kinds may still
					// lack the independent evidence needed for generation.
					_, e := AnalyzeAll(raw, "auto")
					if (e == ErrReference) != (i != j) {
						t.Fatalf("%s + %s: %v", first, second, e)
					}
					if _, e = a.header([]string{first}); e != nil || !a.columns[reference] {
						t.Fatal(first, e)
					}
				}
			}
		}
	}
}

func TestPlaceholderKeysCannotSupplyEvidence(t *testing.T) {
	for _, set := range [][]string{{"—", "N/A", "未填写"}, {"–", "--", "无编号"}, {" #N/A ", "null", "未提供"}} {
		var s strings.Builder
		s.WriteString("矿区,井筒,工单号,设备类型,环节,序号,附件数\n")
		for _, k := range set {
			for i, v := range []string{"交接班", "排水复核", "归档"} {
				fmt.Fprintf(&s, "A,B,%s,矿用排水泵,%s,%d,14\n", k, v, i+1)
			}
			if _, e := AnalyzeAll([]byte("行业,工单分区,工单号\n矿业,"+k+",123"), "auto"); e != ErrPartition {
				t.Fatal(k, e)
			}
		}
		a, e := Analyze([]byte(s.String()), "auto")
		if e != nil || a.values.Stages != (route{}) || a.values.Load != 0 || a.values.Assets != 0 || !a.values.Unlinked {
			t.Fatal("placeholders voted", a, e)
		}
	}
	if v, e := Analyze([]byte("矿区,井筒,工单号,设备类型\nA,B,0,排水泵\nA,B,01,排水泵\nA,B,1,排水泵"), "auto"); e != nil || v.values.Assets == 0 {
		t.Fatal("valid identifiers lost", e)
	}
}

func TestOneEvidenceFamilyPerLabel(t *testing.T) {
	for _, s := range []string{"托盘号,pallet_id", "pallet-id,托盘号", "托盘号,运单号", "pallet id,运单号"} {
		p, e := PlanColumns([]byte(s))
		if e != nil || p.Industry != "待核实" {
			t.Fatal(p, e)
		}
		if _, e = Analyze([]byte(s), "auto"); e != ErrWeak {
			t.Fatal("duplicate anchor", s, e)
		}
	}
	for _, s := range []string{"托盘号,波次号", "pallet_id,波次号", "pallet id,picking wave"} {
		if v, e := Analyze([]byte(s), "auto"); e != nil || library[v.values.Sector-1].code != "logistics" {
			t.Fatal("lost distinct family", s, e)
		}
	}
	for _, s := range []string{"井下排水泵", "井下泵站", "矿用排水泵"} {
		for _, sector := range []string{"auto", "medical", "mining"} {
			if _, e := Analyze([]byte("院区,科室,工单号,设备类型,环节,序号\nA,B,1,"+s+",排水复核,2"), sector); e != ErrMixed {
				t.Fatal("missed sector conflict", s, e)
			}
		}
	}
}

func TestOrdinaryAndDedicatedLoads(t *testing.T) {
	var batches = []equipmentBatch{{3, "排水泵", "巡检", "1", "早班"}}
	for _, asset := range []string{"矿卡", "采装设备", "风机", "矿石输送线"} {
		batches = append(batches, equipmentBatch{2, asset, "巡检", "16", "夜班 中班"})
	}
	raw := equipmentInput(batches...)
	p, e := Analyze(raw, "auto")
	if e != nil || p.values.Assets != 1 || p.values.Load != 0 || p.values.Shifts != 0 || !p.values.IncompleteAssets {
		t.Fatalf("borrowed evidence: %+v %v", p, e)
	}
	v, e := p.Render(1)
	if e != nil || len(v.Report.ReviewNotes) != 1 || !strings.Contains(v.Report.ReviewNotes[0], "未能归入") || bytes.Contains(v.Scenario, []byte("未能归入")) {
		t.Fatal(v.Report, e)
	}
	for _, n := range []int{1, 2, 3, 4, 5} {
		test := slices.Clone(batches[:n])
		for i := range test {
			test[i].stage = "排水复核"
		}
		result, e := AnalyzeAll(equipmentInput(test...), "auto")
		if n == 1 && (e != nil || len(result) != 1) || n > 1 && (e != ErrConflict || len(result) != 0) {
			t.Fatal(n, e)
		}
	}
	valid := equipmentBatch{3, "矿卡", "巡检", "2", "早班"}
	for i, qty := range []string{"2", "7", "18"} {
		other := equipmentBatch{2, "风机", "巡检", qty, "夜班"}
		a, e := Analyze(equipmentInput(valid, other), "auto")
		if e != nil || a.values.Assets != 4 || (a.values.Load == 1) != (i == 0) || !a.values.IncompleteAssets {
			t.Fatal(a.values, e)
		}
	}
}

func TestAmbiguousAssetDuringSameOrder(t *testing.T) {
	raw := equipmentInput(equipmentBatch{3, "矿卡", "巡检", "4", "早班"}, equipmentBatch{4, "排水泵", "巡检", "14", "夜班"})
	for i, key := range []string{"", "  ", "井下泵站", "UNKNOWN-EQUIPMENT", "风机", "-", "___", strings.Repeat("x", 513)} {
		r := bytes.Replace(raw, []byte("SX-7,排水泵,巡检"), []byte("SX-7,"+key+",巡检"), 1)
		all, e := AnalyzeAll(r, "auto")
		if i < 3 {
			if e != nil || len(all) != 2 {
				t.Fatal("blank or alias", strconv.Itoa(i), e)
			}
		} else if e != ErrFragmented || len(all) > 0 {
			t.Fatal("unknown or second asset disappeared", i, e)
		}
	}
}
