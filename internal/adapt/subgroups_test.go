package adapt

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

// All records are synthetic. A class is deliberately reused across
// several paths and an asset may have several load cohorts on one path.
type equipmentBatch struct {
	n                         int
	asset, stage, qty, shifts string
}

func equipmentInput(sets ...equipmentBatch) []byte {
	var b bytes.Buffer
	b.WriteString("矿区,井筒,工单号,设备类型,环节,步骤号,附件数,班次,备注\n")
	id := 0
	for _, set := range sets {
		shifts := strings.Split(set.shifts, " ")
		for i := 0; i < set.n; i++ {
			id++
			for j, stage := range []string{"交接班", set.stage, "归档"} {
				fmt.Fprintf(&b, "SX-SITE,SX-LEVEL,SX-%d,%s,%s,%d,%s,%s,SX-NOTE\n", id, set.asset, stage, j+1, set.qty, shifts[i%len(shifts)])
			}
		}
	}
	return b.Bytes()
}

func TestEquipmentSubgroupsMatchIndependentProfiles(t *testing.T) {
	truck := equipmentBatch{6, "矿卡", "巡检", "2", "早班 夜班"}
	pump := equipmentBatch{9, "排水泵", "巡检", "19", "早班 中班 夜班"}
	source := equipmentInput(truck, pump)
	if _, e := Analyze(source, "auto"); e != ErrMultiple {
		t.Fatal("implicit selection", e)
	}
	all, e := AnalyzeAll(source, "auto")
	if e != nil || len(all) != 2 {
		t.Fatal("expected two groups", e)
	}
	if all[0].values.Stages == (route{}) || all[0].values.Stages != all[1].values.Stages {
		t.Fatal("different paths")
	}
	for _, v := range []int{1, 2, 9999} {
		group, e := Assemble(all, v)
		if e != nil {
			t.Fatal(e)
		}
		for i, x := range []struct {
			input        equipmentBatch
			name         string
			load, shifts uint8
		}{
			{pump, "排水泵组", 3, 3}, {truck, "矿用运输车", 1, 2},
		} {
			p := all[i].values
			if !p.Partitioned || p.Omitted || p.Unlinked || p.Basis != headers || p.Load != x.load || p.Shifts != x.shifts ||
				len(group.Flows[i].Equipment) != 1 || group.Flows[i].Equipment[0] != x.name {
				t.Fatalf("flow %d: %+v %+v", i, p, group.Flows[i])
			}
			one, e := Generate(equipmentInput(x.input), Options{Variant: v})
			if e != nil || !bytes.Equal(one.Scenario, group.Profiles[i]) || one.Report.Scenario != group.Flows[i].Profile {
				t.Fatalf("group %d differs from independent import: %v", i, e)
			}
			for _, b := range [][]byte{group.Index, group.Reviews[i], group.Profiles[i]} {
				if bytes.Contains(b, []byte("SX-")) {
					t.Fatal("private value in output")
				}
			}
		}
	}
}

func TestEquipmentSubgroupsThresholds(t *testing.T) {
	truck := equipmentBatch{3, "矿卡", "巡检", "4", "白班"}
	pump := equipmentBatch{3, "排水泵", "巡检", "13", "晚班"}
	fan := func(n int, qty string) equipmentBatch { return equipmentBatch{n, "风机", "巡检", qty, ""} }
	for _, x := range []struct {
		name  string
		input []equipmentBatch
		loads []uint8
		err   error
	}{
		{"equal bins", []equipmentBatch{truck, fan(3, "2")}, []uint8{1}, nil},
		{"one unsupported class", []equipmentBatch{truck, fan(2, "20")}, []uint8{0}, nil},
		{"one stable bin only", []equipmentBatch{truck, fan(3, "")}, []uint8{0}, nil},
		{"exactly three each", []equipmentBatch{truck, pump}, []uint8{3, 1}, nil},
		{"third class shares a bin", []equipmentBatch{truck, fan(3, "4"), pump}, []uint8{3, 1, 1}, nil},
		{"third class exactly two thirds", []equipmentBatch{truck, fan(4, "8"), pump, fan(2, "")}, []uint8{3, 2, 1}, nil},
		{"third class below two thirds", []equipmentBatch{truck, fan(3, "8"), pump, fan(2, "")}, nil, ErrFragmented},
		{"third class too small", []equipmentBatch{truck, pump, fan(2, "8")}, nil, ErrFragmented},
		{"unknown equipment", []equipmentBatch{truck, pump, {1, "未收录", "巡检", "2", ""}}, nil, ErrFragmented},
		{"blank equipment", []equipmentBatch{truck, pump, {1, "", "巡检", "2", ""}}, nil, ErrFragmented},
		{"specialized stage incompatible", []equipmentBatch{{3, "矿卡", "排水巡检", "4", ""}, {3, "排水泵", "排水巡检", "13", ""}}, nil, ErrConflict},
		{"no valid path", []equipmentBatch{{3, "矿卡", "无此环节", "4", ""}, {3, "排水泵", "无此环节", "13", ""}}, []uint8{0}, nil},
	} {
		t.Run(x.name, func(t *testing.T) {
			all, e := AnalyzeAll(equipmentInput(x.input...), "auto")
			if e != x.err || len(all) != len(x.loads) {
				t.Fatalf("templates=%v err=%v", all, e)
			}
			for i, g := range all {
				if g.values.Load != x.loads[i] || g.values.Partitioned != (len(x.loads) > 1) {
					t.Fatalf("group %d: %+v", i, g.values)
				}
			}
		})
	}
}

func TestEquipmentSubgroupsDoNotDoubleCount(t *testing.T) {
	truck := equipmentBatch{3, "矿卡", "巡检", "4", "白班"}
	pump := equipmentBatch{3, "排水泵", "巡检", "13", "晚班"}
	// The same order appears under two known classes. The other six
	// already support divergent loads, so neither pooling nor dropping
	// the ambiguous order silently is acceptable.
	src := equipmentInput(truck, pump, equipmentBatch{1, "矿卡", "巡检", "4", ""})
	ambiguous := append(src, []byte("SX-SITE,SX-LEVEL,SX-7,排水泵,巡检,2,4,,x\n")...)
	if all, e := AnalyzeAll(ambiguous, "auto"); e != ErrFragmented || len(all) != 0 {
		t.Fatal(all, e)
	}
	// Three orders in the third cohort, one with inconsistent counts.
	// Repeating the contradictory rows cannot create another vote.
	src = equipmentInput(truck, pump, equipmentBatch{3, "风机", "巡检", "5", ""})
	src = append(src, bytes.Repeat([]byte("SX-SITE,SX-LEVEL,SX-7,风机,巡检,2,1,,x\n"), 48)...)
	if all, e := AnalyzeAll(src, "auto"); e != ErrFragmented || len(all) != 0 {
		t.Fatal(all, e)
	}

	src = equipmentInput(truck, pump, equipmentBatch{1, "未知", "未知", "", ""})
	src = append(src, []byte("x,y,,矿卡,巡检,2,4,,x\n")...)
	all, e := AnalyzeAll(src, "auto")
	if e != nil || len(all) != 2 {
		t.Fatal(all, e)
	}
	for i, g := range all {
		p := g.values
		if !p.Unlinked || !p.Omitted || !p.Partitioned || p.Load != []uint8{3, 1}[i] {
			t.Fatalf("lost review information: %+v", p)
		}
	}
}

func TestEquipmentSubgroupsGlobalCap(t *testing.T) {
	// Seven objects on one path plus another complete path reach the cap.
	var sets []equipmentBatch
	for i, kind := range []string{"排水泵", "风机", "矿卡", "皮带机", "破碎机", "提升机", "电铲"} {
		sets = append(sets, equipmentBatch{3, kind, "巡检", []string{"2", "7", "13"}[i%3], "白班"})
	}
	sets = append(sets, equipmentBatch{3, "风机", "通风检查", "2", "白班"})
	all, e := AnalyzeAll(equipmentInput(sets...), "auto")
	if e != nil || len(all) != MaxFlows {
		t.Fatal(all, e)
	}
	for i, g := range all {
		p := g.values
		if !p.Partitioned || i < 7 && (p.Assets != 1<<i || p.Stages[1] != 2) || i == 7 && p.Stages[1] != 3 {
			t.Fatal(i, p)
		}
	}
	sets = append(sets, equipmentBatch{3, "矿卡", "运输交接", "2", "白班"})
	if partial, e := AnalyzeAll(equipmentInput(sets...), "auto"); e != ErrFragmented || len(partial) != 0 {
		t.Fatal(partial, e)
	}
}

func TestEquipmentSubgroupsStableWithReorderedRows(t *testing.T) {
	source := equipmentInput(equipmentBatch{3, "矿卡", "巡检", "2", "白班"}, equipmentBatch{6, "排水泵", "巡检", "19", "早班 晚班"})
	all, e := AnalyzeAll(source, "auto")
	if e != nil || len(all) != 2 {
		t.Fatal(e)
	}
	rows, e := csv.NewReader(bytes.NewReader(source)).ReadAll()
	if e != nil {
		t.Fatal(e)
	}
	rng := rand.New(rand.NewSource(1043))
	for i := 0; i < 32; i++ {
		r := append([][]string(nil), rows...)
		r = append(r, rows[1+rng.Intn(len(rows)-1)])
		rng.Shuffle(len(r)-1, func(i, j int) { r[i+1], r[j+1] = r[j+1], r[i+1] })
		var buf bytes.Buffer
		if e = csv.NewWriter(&buf).WriteAll(r); e != nil {
			t.Fatal(e)
		}
		data := bytes.ReplaceAll(buf.Bytes(), []byte("SX-"), []byte(fmt.Sprintf("OTHER-%d-", i)))
		got, e := AnalyzeAll(data, "auto")
		if e != nil || !reflect.DeepEqual(all, got) {
			t.Fatalf("changed result in iteration %d: %v", i, e)
		}
	}
}
