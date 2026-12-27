package adapt

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// Two independently numbered sites. If identity is taken from case_id
// alone, their middle steps would compose a path neither site followed.
func separateSites(part, unique, other bool) []map[string]string {
	var rows []map[string]string
	for j := 0; j < 2; j++ {
		phases := []string{"接班", "巡检", "归档"}
		mid := 20
		item, qty := "排水泵", "3"
		if j == 1 {
			mid = 30
			phases[1] = "检修"
			item, qty = "风机", "18"
			if other {
				mid = 20
				item = "transport cart"
				phases = []string{"receipt", "service review", "archive"}
			}
		}
		for i := 1; i <= 3; i++ {
			id := strconv.Itoa(i)
			if unique {
				id = fmt.Sprintf("UNIQUE-%d-%s", j, id)
			}
			for k, step := range []int{10, mid, 40} {
				row := map[string]string{"工单号": id, "矿区": fmt.Sprintf("SYNTH-SITE-%d", j), "井筒": "SYNTH-AREA", "环节": phases[k], "序号": strconv.Itoa(step), "设备类型": item, "附件数": qty}
				if part {
					row["工单分区"] = fmt.Sprintf("SYNTH-PART-%d", j)
				}
				rows = append(rows, row)
			}
		}
	}
	return rows
}

func TestReferencePartitionAndScope(t *testing.T) {
	asJSON := func(rows []map[string]string) []byte {
		b, e := json.Marshal(rows)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	render := func(data []byte) Collection {
		choices, e := AnalyzeAll(data, "auto")
		if e != nil || len(choices) != 2 {
			t.Fatalf("bad scoped sample: %v %d", e, len(choices))
		}
		for i, c := range choices {
			if len(c.Choice(i+1).Steps) != 3 {
				t.Fatal("spliced steps across sites")
			}
		}
		clear(data)
		b, e := Assemble(choices, 1)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	for _, cross := range []bool{false, true} {
		for _, sector := range []string{"auto", "mining", "medical"} {
			w, e := AnalyzeAll(asJSON(separateSites(false, false, cross)), sector)
			if e != ErrSite || len(w) != 0 {
				t.Fatal("unscoped collision accepted", e, sector)
			}
			if cross {
				w, e = AnalyzeAll(asJSON(separateSites(true, false, cross)), sector)
				if e != ErrMixed || len(w) != 0 {
					t.Fatal("other industry was hidden", e, sector)
				}
			}
		}
	}
	want := render(asJSON(separateSites(false, true, false)))
	rng := rand.New(rand.NewSource(8275031))
	for i := 0; i < 100; i++ {
		src := separateSites(true, false, false)
		for _, r := range src {
			r["矿区"] += fmt.Sprintf("-%d", i)
			r["工单分区"] += fmt.Sprintf("#%d", i)
			r["工单号"] += fmt.Sprintf(":%d", i)
			if i%3 == 0 {
				r["矿区"] = ""
			}
			if i%2 == 0 {
				r["case_namespace"] = r["工单分区"]
				delete(r, "工单分区")
			}
			if rng.Intn(3) == 0 {
				src = append(src, r)
			}
		}
		rng.Shuffle(len(src), func(i, j int) { src[i], src[j] = src[j], src[i] })
		b := asJSON(src)
		if i%2 != 0 {
			var buf bytes.Buffer
			writer := csv.NewWriter(&buf)
			names := strings.Split("工单分区,矿区,井筒,工单号,设备类型,环节,序号,附件数", ",")
			if e := writer.Write(names); e != nil {
				t.Fatal(e)
			}
			for _, row := range src {
				var values []string
				for _, k := range names {
					values = append(values, row[k])
				}
				if e := writer.Write(values); e != nil {
					t.Fatal(e)
				}
			}
			writer.Flush()
			if writer.Error() != nil {
				t.Fatal(writer.Error())
			}
			b = buf.Bytes()
		}
		if got := render(b); !reflect.DeepEqual(got, want) {
			t.Fatalf("partition changed a public file at trial %d", i)
		}
	}
}

func TestPartitionRequiredForAllLinkedRecords(t *testing.T) {
	const before = `{"行业":"矿业","工单号":12}`
	const after = `{"行业":"矿业","工单号":12,"工单分区":1}`
	for _, raw := range []string{
		"[" + before + "," + after + "]", "[" + after + "," + before + "]",
		"行业,工单分区,工单号\n矿业, ,12",
		"行业,工单分区,工单号\n矿业," + strings.Repeat("P", 513) + ",12",
		`[{"行业":"矿业","工单号":1,"工单分区":null}]`,
	} {
		if got, e := AnalyzeAll([]byte(raw), "auto"); e != ErrPartition || len(got) != 0 {
			t.Fatal("mixed scope", e)
		}
	}
	for _, raw := range []string{
		"行业,工单分区,case_namespace,工单号\n矿业,x,y,1",
		`[{"行业":"矿业","工单号":"\ud800","工单分区":4}]`,
		`[{"行业":"矿业","工单号":"x","工单分区":"\udc00"}]`,
		`[{"行业":"矿业","工单号":1,"工单分区":1.0}]`,
		`[{"行业":"矿业","工单号":1,"工单分区":true}]`,
		`[{"行业":"矿业","工单号":1,"矿区":false}]`,
	} {
		if got, e := AnalyzeAll([]byte(raw), "auto"); e != ErrFormat || len(got) != 0 {
			t.Fatal("lossy key accepted", e)
		}
	}
	plan := checkedPlan(t, []byte("case_partition,order_id,stage,step_no"))
	if !plan.Ready || plan.Skeleton != "工单分区,工单号,环节,环节序号\n" || plan.Rows[0].Role != "工单分区" || plan.Rows[0].Needed {
		t.Fatal(plan)
	}
}

func TestPartitionBoundariesAndDistinctCases(t *testing.T) {
	// Joining with either a colon or no separator would collide on these.
	const raw = "行业,工单分区,工单号,设备类型,来源站点编号\n矿业,a,b:c,排水泵,1\n矿业,a:b,c,排水泵,2\n矿业,ab,:c,排水泵,3\n"
	a, e := Analyze([]byte(raw), "auto")
	if e != nil || a.values.Assets == 0 {
		t.Fatal("partition/ref boundary lost", e)
	}
	const repeats = "行业,工单分区,工单号,设备类型\n矿业,甲,1,排水泵\n矿业,乙,1,排水泵\n矿业, 甲 , 1 ,排水泵\n"
	a, e = Analyze([]byte(repeats), "auto")
	if e != nil || a.values.Assets != 0 {
		t.Fatal("case counted twice", e)
	}
	// Site information may be on one row only. Movement between stations
	// within a single site must not split or veto the order.
	const harmless = "矿区,井筒,工单号,工单分区,工作面,班次\n甲,一,7,1,三,早班\n,二,7,1,五,夜班\n甲,三,7,1,九,中班"
	if _, e := AnalyzeAll([]byte(harmless), "auto"); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"矿区", "mine_site", "warehouse_id", "车间", "院区", "source_site"} {
		b := []byte(name + ",工单分区,工单号\nPRIVATE-A,LOCAL,1\nPRIVATE-B,LOCAL,1")
		if got, e := AnalyzeAll(b, "auto"); e != ErrSite || len(got) != 0 || strings.Contains(e.Error(), "PRIVATE") {
			t.Fatal("expected ambiguity without identifiers", name, e)
		}
	}
}
