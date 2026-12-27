package intake

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
)

const basic = "行业,工单号,设备类型,环节,事件序号\n"

func ticket(id string) string {
	return fmt.Sprintf("矿业,%[1]s,矿卡,交接班,100\n矿业,%[1]s,矿卡,车辆交接,200\n矿业,%[1]s,矿卡,归档,300\n", id)
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "intake", "mine-"+name+".csv"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func accepted(t *testing.T, text string, want Quality) []adapt.Template {
	t.Helper()
	raw := []byte(text)
	result, q, err := Events(raw)
	if err != nil || len(result) == 0 || q != want || string(raw) != text {
		t.Fatalf("unexpected intake result %d %+v %v", len(result), q, err)
	}
	return result
}

func rejected(t *testing.T, text string, expected error) {
	t.Helper()
	results, q, err := Events([]byte(text))
	if err == nil || expected != nil && err != expected || results != nil || q != (Quality{}) || strings.Contains(err.Error(), "CANARY") {
		t.Fatalf("expected a constant rejection, got %d %+v %v", len(results), q, err)
	}
}

func TestEquivalentSamples(t *testing.T) {
	sequence, times := fixture(t, "sequence"), fixture(t, "time")
	want := accepted(t, sequence, Quality{})
	if len(want) != 1 || strings.Join(want[0].Choice(1).Steps, "/") != "班次交接/运输交接/交接归档" || strings.Join(want[0].Choice(1).Equipment, "/") != "矿用运输车" {
		t.Fatal("same number in distinct partitions did not form three complete orders")
	}
	original, err := adapt.Assemble(want, 1)
	if err != nil {
		t.Fatal(err)
	}
	rows := strings.Split(strings.TrimSuffix(times, "\n"), "\n")
	slices.Reverse(rows[1:])
	swapped := strings.NewReplacer("DEMO-", "CANARY-", ",甲,", ",AREA-1,", ",乙,", ",AREA-2,", ",3,早班", ",4,早班", "矿用运输车", "矿卡", "交接归档", "归档").Replace(strings.Join(rows, "\n"))
	for _, text := range []string{times, swapped, "\ufeff" + strings.ReplaceAll(sequence, "\n", "\r\n")} {
		got := accepted(t, text, Quality{})
		c, err := adapt.Assemble(got, 1)
		if err != nil || !reflect.DeepEqual(c, original) {
			t.Fatal("equivalent business events should be byte-identical", err)
		}
		public, err := json.Marshal(c.Flows)
		if err != nil {
			t.Fatal(err)
		}
		for _, part := range [][]byte{c.Index, c.Profiles[0], c.Reviews[0], public} {
			for _, secret := range []string{"DEMO-", "CANARY-", "AREA-", "2026-01-", "2025-12-", "08:01:00", "事件时间", "工单分区"} {
				if bytes.Contains(part, []byte(secret)) {
					t.Fatal("published source evidence")
				}
			}
		}
	}
	// Compare to a separately prepared, dense batch without partitions.
	raw := basic + ticket("1") + ticket("01") + ticket("001")
	ref := strings.NewReplacer("事件序号", "序号,附件数,班次", ",100\n", ",1,3,早班\n", ",200\n", ",2,3,早班\n", ",300\n", ",3,3,早班\n").Replace(raw)
	dense, err := adapt.AnalyzeAll([]byte(ref), "auto")
	if err != nil || !slices.Equal(dense, want) {
		t.Fatal("adapter disagreed with dense reference", err)
	}
	noStats := accepted(t, raw, Quality{true, true})
	if len(noStats[0].Choice(1).Equipment) != 1 {
		t.Fatal("leading zeros lost")
	}
}

func TestTimeAndSequence(t *testing.T) {
	missing := Quality{true, true}
	a := ticket("A") + ticket("B") + ticket("C")
	want := accepted(t, basic+a, missing)
	for _, values := range [][3]string{
		{"2", "10", "18446744073709551615"},
		{"0001-01-01T00:00:00Z", "2000-01-01T00:00:00Z", "9999-12-31T23:59:59.999999999Z"},
		{"2000-01-01T00:00:00.1Z", "2000-01-01T00:00:00.100000001Z", "2000-01-01T00:00:00.100000002Z"},
	} {
		h := basic
		if strings.Contains(values[0], "T") {
			h = strings.Replace(h, "事件序号", "事件时间", 1)
		}
		text := h + strings.NewReplacer("100", values[0], "200", values[1], "300", values[2]).Replace(a)
		got := accepted(t, text, missing)
		if !slices.Equal(got, want) {
			t.Fatal("order differed")
		}
	}
	for _, bad := range []string{"", "0", "-2", "+2", "２", " 2", "2 ", "2.0", "2e1", "18446744073709551616", "00100"} {
		rejected(t, basic+strings.Replace(a, "200", bad, 1), errOrder)
	}
	times := fixture(t, "time")
	for _, bad := range []string{"2026-01-01T00:01:00Z", "2025-12-31T19:01:00.000-05:00", "01/01/26 08:03:00", "2026-01-01T00:02:00", "2026-01-01T00:02:00-00:00", "2026-01-01T00:02:00+24:00", "2026-01-01T00:02:00-00:60", "2026-01-01T00:02:00.0000000001Z", "2026-01-01T0:02:00Z", "2026-02-30T00:02:00Z", "2026-01-01T00:02:00,1Z", "2026-01-01T00:02:60Z", "2026-01-01 00:02:00+08:00"} {
		rejected(t, strings.Replace(times, "2026-01-01T00:02:00Z", `"`+bad+`"`, 1), errOrder)
	}
	rejected(t, strings.Replace(times, "矿业", "医疗", 1), nil)
	rejected(t, strings.Replace(times, "矿用运输车", "转运推车", 1), nil)
}

func TestUntrustedShapeAndKeys(t *testing.T) {
	good := basic + ticket("CANARY")
	for _, bad := range []string{"", basic, "[]", "\xff", "\x00", good + "CANARY\n", strings.Replace(good, "工单号", "入库单号", 1), strings.Replace(good, "事件序号", "事件时间,事件序号", 1), strings.Replace(good, "事件序号", "行业", 1), strings.Replace(good, "环节", "环节 ", 1), strings.Replace(good, "矿业", "", 1), strings.Replace(good, "矿卡", "", 1), strings.Replace(good, "交接班", "", 1), strings.Replace(good, "矿卡", "CANARY", 1), strings.Replace(good, "矿业", `"CANARY`, 1)} {
		rejected(t, bad, nil)
	}
	for _, column := range []string{"来源站点", "矿区", "工单编号", "未知列", "行业", "事件时间", ""} {
		table := strings.Replace(good, "行业,", column+",行业,", 1)
		table = strings.ReplaceAll(table, "矿业,", "CANARY,矿业,")
		rejected(t, table, errColumns)
	}
	partitioned := fixture(t, "sequence")
	for _, v := range []string{"", " ", " 1", "1 ", "甲\t乙", "甲 乙", "\u200b", "甲\ufffd", "-", "--", "—", "未知", "未填写", "无编号", "N/A", "Null", "@CANARY", "=CANARY", "a--b", "A_", "-1", "1.0", "甲/乙", strings.Repeat("A", 513)} {
		rejected(t, basic+ticket(v), errID)
		rejected(t, strings.Replace(partitioned, ",甲,", ","+v+",", 1), errPartition)
	}
	rejected(t, strings.ReplaceAll(partitioned, ",乙,", ",甲,"), nil)
	rejected(t, strings.ReplaceAll(partitioned, ",甲,", ",,"), errPartition)
	rejected(t, strings.ReplaceAll(strings.ReplaceAll(partitioned, ",甲,", ",,"), ",乙,", ",,"), errPartition)
}

func TestEveryOrderMustClose(t *testing.T) {
	acceptedThree := basic + ticket("01") + ticket("02") + ticket("03")
	for _, v := range []string{
		"矿业,A,矿卡,车辆交接,1\n",
		strings.Replace(ticket("A"), "交接班", "巡检", 1),
		strings.Replace(ticket("A"), "归档", "巡检", 1),
		strings.Replace(ticket("A"), "车辆交接", "CANARY", 1),
		strings.Replace(ticket("A"), "矿卡", "采装设备", 1),
		strings.Replace(ticket("A"), "车辆交接", "排水复核", 1),
		ticket("A") + "矿业,A,矿卡,运输交接,201\n",
		ticket("A") + "矿业,A,矿卡,运输交接,200\n",
		ticket("A") + "矿业,A,矿卡,设备巡检,301\n",
		"制造业,A,成型工位,生产领料,1\n制造业,A,成型工位,首件确认,2\n制造业,A,成型工位,完工交接,3\n",
	} {
		rejected(t, acceptedThree+v, nil)
	}
	// A legitimate minority route remains subject to the adapter's privacy rules.
	minority := strings.NewReplacer("车辆交接", "排水复核", "矿卡", "井下排水泵").Replace(ticket("A"))
	got := accepted(t, acceptedThree+minority, Quality{true, true})
	if len(got) != 1 {
		t.Fatal("rare path was published")
	}
	o, err := got[0].Render(1)
	if err != nil || !strings.Contains(strings.Join(o.Report.ReviewNotes, ""), "未纳入") {
		t.Fatal("missing omission warning", err)
	}
}

func TestQualityIsPerOrder(t *testing.T) {
	s := fixture(t, "sequence")
	for _, tt := range []struct {
		from, to string
		expected Quality
	}{
		{"300,3,早班", "300,,早班", Quality{MissingLoad: true}},
		{"300,3,早班", "300,3,", Quality{MissingShift: true}},
		{"100,,", "100,0,早班", Quality{}},
		{"100,,", "100,4,夜班", Quality{MissingShift: true}},
		{"100,,", "100,5,", Quality{MissingLoad: true}},
		{"100,,", "100,13,中班", Quality{true, true}},
	} {
		c := accepted(t, strings.Replace(s, tt.from, tt.to, 1), tt.expected)
		o, err := c[0].Render(1)
		if err != nil || (o.Report.Load == "标准档") != tt.expected.MissingLoad {
			t.Fatalf("quality changed a vote %v %v", o.Report.Load, err)
		}
	}
	for _, bad := range []string{"-1,早班", "1000001,早班", "4.0,早班", "0,CANARY", "0, 夜班", "CANARY,"} {
		rejected(t, strings.Replace(s, "3,早班", bad, 1), errOptional)
	}
	jsonFlags, _ := json.Marshal(Quality{MissingShift: true})
	if string(jsonFlags) != `{"missing_load":false,"missing_shift":true}` {
		t.Fatal(string(jsonFlags))
	}
}

func TestInputBounds(t *testing.T) {
	rejected(t, strings.Repeat(",", adapt.MaxColumns), adapt.ErrLimit)
	rejected(t, strings.Repeat("x", adapt.MaxBytes+1), adapt.ErrLimit)
	rejected(t, basic+ticket(strings.Repeat("a", adapt.MaxCell+1)), adapt.ErrLimit)
	var data strings.Builder
	data.WriteString(basic)
	for i := 0; i < 1024; i++ {
		data.WriteString(ticket(fmt.Sprint(i)))
		fmt.Fprintf(&data, "矿业,%d,矿卡,设备巡检,150\n", i)
	}
	accepted(t, data.String(), Quality{true, true})
	rejected(t, data.String()+"矿业,CANARY,矿卡,设备巡检,150\n", adapt.ErrLimit)
}

// The report can be byte-identical at six and four votes out of six. The
// caller still needs to see the missing evidence before approving a change.
func TestThinEvidenceWithTwoRoutes(t *testing.T) {
	makeBatch := func(missing int, reverse bool) string {
		var lines []string
		for i := 0; i < 9; i++ {
			object, middle, count := "排水泵组", "排水复核", "18"
			if i >= 6 {
				object, middle, count = "矿卡", "车辆交接", "3"
			}
			if i < missing {
				count = ""
			}
			for j, stage := range []string{"交接班", middle, "归档"} {
				load := ""
				if j == 2 {
					load = count
				}
				lines = append(lines, fmt.Sprintf("矿业,%s,\"%d\",%d,早班,%s,%s", object, i, (j+1)*100, stage, load))
			}
		}
		if reverse {
			slices.Reverse(lines)
		}
		return "行业,设备类型,工单号,事件序号,班次,环节,附件数\n" + strings.Join(lines, "\n")
	}
	full := accepted(t, makeBatch(0, false), Quality{})
	margin := accepted(t, makeBatch(2, true), Quality{MissingLoad: true})
	below := accepted(t, makeBatch(3, false), Quality{MissingLoad: true})
	if len(full) != 2 || len(below) != 2 || !slices.Equal(full, margin) || full[0] == below[0] || full[1] != below[1] {
		t.Fatal("support or missing evidence leaked between workflows")
	}
}

// Joining the two key components with a delimiter would merge the first
// two records and turn the three independent orders into only two.
func TestIndependentPartitionKeys(t *testing.T) {
	raw := "工单分区," + basic
	for _, pair := range [][2]string{{"A-B", "C"}, {"A", "B-C"}, {"A", "C"}} {
		raw += strings.ReplaceAll(ticket(pair[1]), "矿业,", pair[0]+",矿业,")
	}
	got := accepted(t, raw, Quality{true, true})
	if strings.Join(got[0].Choice(1).Equipment, "") != "矿用运输车" {
		t.Fatal("ambiguous partition join")
	}
}
