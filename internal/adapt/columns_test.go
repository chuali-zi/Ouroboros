package adapt

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func checkedPlan(t testing.TB, raw []byte) ColumnPlan {
	t.Helper()
	plan, err := PlanColumns(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(plan.Skeleton, "\n") || strings.Count(plan.Skeleton, "\n") != 1 {
		t.Fatal("skeleton must be one CSV header")
	}
	again, err := PlanColumns([]byte(plan.Skeleton))
	if err != nil || again.Skeleton != plan.Skeleton || again.Industry != plan.Industry || !again.Ready || len(again.Rows) > MaxColumns {
		t.Fatal("skeleton changed its meaning", err)
	}
	return plan
}

func TestPlanColumnsPrivacyAndAliases(t *testing.T) {
	raw := []byte("\xef\xbb\xbfMINE_SITE,Haul-bench,CaseID,Stage,step-no,equipment_type,attachments,SHIFT,\"PRIVATE,site\",员工姓名,联系方式\r\n")
	plan := checkedPlan(t, raw)
	clear(raw)
	other := checkedPlan(t, []byte(`{
       "columns":["矿山","采掘工作面","交接单号","流程节点","序号","对象类型","附件份数","工作班次","地址","私人备注","演练员工"]
    }`))
	if !reflect.DeepEqual(plan, other) {
		t.Fatal("aliases or private names changed the plan")
	}
	if !plan.Ready || plan.Industry != "矿业" || plan.Skeleton != "矿区,井筒,工单号,环节,环节序号,设备类型,附件数,班次\n" {
		t.Fatal(plan)
	}
	roles := []string{"行业线索", "行业线索", "工单编号", "环节", "环节序号", "设备类型", "附件数", "班次", "其他", "其他", "其他"}
	if len(plan.Rows) != len(roles) {
		t.Fatal(len(plan.Rows))
	}
	for i, r := range plan.Rows {
		if r.Index != i+1 || r.Role != roles[i] || r.Use == "" || r.Needed != (i >= 2 && i <= 4) {
			t.Fatalf("column %d: %#v", i, r)
		}
		if i < 2 && r.Use != "仅需列名" || i >= 8 && r.Use != "无需提供" {
			t.Fatal(r)
		}
	}
	b, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"PRIVATE", "MINE_SITE", "Haul-bench", "CaseID", "员工姓名", "联系方式", "地址", "私人备注", "演练员工", "采掘工作面", "交接单号"} {
		if bytes.Contains(b, []byte(key)) {
			t.Fatal("source spelling in public output")
		}
	}
	// The header alone is enough for the basic mining profile. It does
	// not supply evidence for a learned workflow, object or quantity.
	tpl, err := Analyze([]byte(plan.Skeleton), "auto")
	if err != nil || !tpl.values.Shape || tpl.values.Stages != (route{}) || tpl.values.Assets != 0 || tpl.values.Load != 0 {
		t.Fatal("learned from names alone", err)
	}
}

func TestPlanReadinessAndIndustryAreIndependent(t *testing.T) {
	for mask := 0; mask < 8; mask++ {
		cols := []string{"矿区", "采区", "PRIVATE"}
		for i, s := range []string{"ticket_id", "event", "step_no"} {
			if mask&(1<<i) != 0 {
				cols = append(cols, s)
			}
		}
		got := checkedPlan(t, []byte(strings.Join(cols, ",")))
		if got.Industry != "待核实" || got.Ready != (mask == 7) || got.Skeleton != "矿区,工单号,环节,环节序号\n" {
			t.Fatalf("mask %d: %#v", mask, got)
		}
		if _, err := Analyze([]byte(got.Skeleton), "auto"); err != ErrWeak {
			t.Fatal("invented a second cue", err)
		}
	}
	xs := checkedPlan(t, []byte("姓名,电话"))
	if xs.Ready || xs.Industry != "待核实" || xs.Skeleton != "工单号,环节,环节序号\n" {
		t.Fatal(xs)
	}
	ys := checkedPlan(t, []byte("sector,job_id,activity,sequence"))
	if !ys.Ready || ys.Industry != "待核实" || ys.Skeleton != "行业,工单号,环节,环节序号\n" || ys.Rows[0].Role != "行业" || ys.Rows[0].Needed {
		t.Fatal(ys)
	}
	if _, err := Analyze([]byte(ys.Skeleton), "auto"); err != ErrWeak {
		t.Fatal("empty declaration supplied industry", err)
	}
	if tpl, err := Analyze([]byte(ys.Skeleton+"矿业,TRAINING,班次交接,1\n"), "auto"); err != nil || tpl.values.Basis != declared {
		t.Fatal("declaration lost", err)
	}
	// One anchor plus the three key fields can become sufficient only
	// after a synthetic event table supplies a corroborated workflow.
	h := checkedPlan(t, []byte("矿区,工单号,环节,序号"))
	var rows strings.Builder
	rows.WriteString(h.Skeleton)
	for i := 0; i < 3; i++ {
		for k, v := range []string{"班次交接", "排水复核", "交接归档"} {
			fmt.Fprintf(&rows, ",DEMO-%d,%s,%d\n", i, v, k+1)
		}
	}
	tpl, err := Analyze([]byte(rows.String()), "auto")
	if err != nil || tpl.values.Basis != supported || tpl.values.Stages != (route{1, 4, 8}) {
		t.Fatal("supported workflow lost", err)
	}
}

// Some catalog entries are both a field and an industry cue. Replanning
// must preserve exactly the original cue families in every domain without
// duplicating business roles or requiring a real source identifier.
func TestEveryColumnCueSurvivesTemplate(t *testing.T) {
	for d, domain := range library {
		for i, family := range domain.anchors {
			for _, name := range strings.Split(family, "|") {
				for j, peer := range domain.anchors {
					cols := []string{name}
					if i != j {
						cols = append(cols, strings.Split(peer, "|")[0])
					}
					plan := checkedPlan(t, []byte(strings.Join(cols, ",")))
					want := "待核实"
					if i != j {
						want = domain.label
					}
					if plan.Industry != want {
						t.Fatalf("%s family %d + %d: %s", domain.code, i, j, plan.Industry)
					}
					var a analysis
					_, err := a.header(strings.Split(strings.TrimSuffix(plan.Skeleton, "\n"), ","))
					if err != nil || a.heads[d] != (1<<i|1<<j) {
						t.Fatalf("lost cue %s %d + %d", domain.code, i, j)
					}
					var expected [fieldCount]bool
					expected[reference], expected[phase], expected[sequence] = true, true, true
					for _, s := range cols {
						if f := index.fields[normalized(s)]; f != unused {
							expected[f] = true
						}
					}
					if a.columns != expected {
						t.Fatalf("altered business roles for %s %d + %d", domain.code, i, j)
					}
				}
			}
		}
	}
	p := checkedPlan(t, []byte("仓库,出库单号"))
	if strings.Contains(p.Skeleton, "入库") || !strings.Contains(p.Skeleton, ",工单号,") {
		t.Fatal("changed outbound to inbound")
	}
	p = checkedPlan(t, []byte("mine_work_order,mine_shift,mine_equipment_type"))
	if p.Industry != "矿业" || p.Rows[0].Role != "工单编号" || p.Rows[1].Role != "班次" || p.Rows[2].Role != "设备类型" {
		t.Fatal("dual-use fields", p)
	}
}

func TestColumnLimitAndAutomaticKeys(t *testing.T) {
	cols := make([]string, MaxColumns)
	// All 64 input names are legal, including commas and escaped quotes.
	for i := range cols {
		cols[i] = fmt.Sprintf("%02d,", i) + strings.Repeat("\"", 253)
	}
	check := func() {
		t.Helper()
		var buf bytes.Buffer
		if e := csv.NewWriter(&buf).WriteAll([][]string{cols}); e != nil {
			t.Fatal(e)
		}
		csvPlan := checkedPlan(t, buf.Bytes())
		raw, _ := json.Marshal(map[string][]string{"columns": cols})
		jsonPlan := checkedPlan(t, raw)
		if !reflect.DeepEqual(csvPlan, jsonPlan) || len(csvPlan.Rows) != MaxColumns || csvPlan.Ready {
			t.Fatal("limit changed plan")
		}
	}
	check()
	copy(cols, []string{"矿区", "井筒", "行业", "设备类型", "附件数", "班次"})
	check()
	// Full-width source with no event keys must still leave room in the
	// output template for all three keys.
	raw, _ := json.Marshal(map[string][]string{"columns": cols})
	p := checkedPlan(t, raw)
	if p.Skeleton != "矿区,井筒,行业,工单号,环节,环节序号,设备类型,附件数,班次\n" {
		t.Fatal(p.Skeleton)
	}
}

func TestPlanColumnsRefusesDataAndConflicts(t *testing.T) {
	for _, x := range []struct {
		raw  string
		want error
	}{
		{"", ErrColumns}, {"\n", ErrColumns}, {"\xff", ErrColumns}, {"x\x00", ErrColumns},
		{"矿区,井筒\nPRIVATE,PRIVATE", ErrColumns}, {"矿区,井筒\r\n\r\n", ErrColumns},
		{"矿区,\"PRIVATE\n井筒\"", ErrColumns}, {"矿区,\"PRIVATE", ErrColumns}, {"矿区,", ErrColumns},
		{"工单号,case_id", ErrColumns}, {"矿区,矿_区", ErrColumns}, {"备注,备注", ErrColumns},
		{"矿区,科室", ErrMixed}, {`{"columns":["mine-site","warehouse"]}`, ErrMixed},
		{`[]`, ErrColumns}, {`[{"行业":"矿业"}]`, ErrColumns}, {`{"columns":[]}`, ErrColumns},
		{`{"columns":"PRIVATE"}`, ErrColumns}, {`{"columns":["PRIVATE",1]}`, ErrColumns},
		{`{"columns":[{"PRIVATE":[]}]}`, ErrColumns}, {`{"columns":["a"],"data":"PRIVATE"}`, ErrColumns},
		{`{"columns":["a"],"columns":["b"]}`, ErrColumns}, {`{"columns":["a"]} {}`, ErrColumns},
		{`{"columns":["a\n"]}`, ErrColumns}, {`{"columns":["a\u0000"]}`, ErrColumns},
		{`{"columns":["工作面","industry","行业"]}`, ErrColumns},
		{strings.Repeat("a,", MaxColumns) + "b", ErrLimit}, {`{"columns":[` + strings.Repeat(`"a",`, MaxColumns) + `"b"]}`, ErrLimit},
		{strings.Repeat("n", 257), ErrLimit}, {strings.Repeat(",", MaxBytes), ErrLimit}, {strings.Repeat("a", MaxBytes+1), ErrLimit},
	} {
		p, err := PlanColumns([]byte(x.raw))
		if err != x.want || !reflect.DeepEqual(p, ColumnPlan{}) || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("unexpected result from %d-byte source: %v", len(x.raw), err)
		}
	}
}

func FuzzPlanColumns(f *testing.F) {
	for _, s := range []string{
		"矿区,工作面,设备类型,员工电话", "mine_work_order,mine_shift", "warehouse,picking_wave", "设备科,矿区",
		`{"columns":["仓库","出库单号","班次"]}`, `{"columns":["job-id","stage","sequence"]}`,
		"a,b\n1,2", "[]", "",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, e := PlanColumns(raw)
		if e != nil {
			if e != ErrColumns && e != ErrLimit && e != ErrMixed {
				t.Fatal(e)
			}
			if !reflect.DeepEqual(p, ColumnPlan{}) {
				t.Fatal("partial preflight on error")
			}
			return
		}
		if len(p.Rows) < 1 || len(p.Rows) > MaxColumns {
			t.Fatal("invalid row count")
		}
		needed := 0
		for i, v := range p.Rows {
			if v.Index != i+1 || v.Role == "" || v.Use == "" {
				t.Fatal("incomplete row")
			}
			if v.Needed {
				needed++
			}
		}
		if p.Ready != (needed == 3) {
			t.Fatal("inconsistent readiness")
		}
		if next := checkedPlan(t, []byte(p.Skeleton)); p.Skeleton != next.Skeleton || p.Industry != next.Industry {
			t.Fatal("inconsistent template")
		}
	})
}
