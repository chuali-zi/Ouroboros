package adapt

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// A workflow supported by three different cases is evidence even when its
// vocabulary has no one-word industry hint. A contradictory sector can come
// from an explicit flag, a column or the schema itself.
func TestReviewConflictingWorkflow(t *testing.T) {
	for d, source := range library {
		for j := 1; j < len(source.steps)-1; j++ {
			step := source.steps[j]
			for _, name := range strings.Split(step.label+"|"+step.aliases, "|") {
				var b strings.Builder
				b.WriteString("case_id,step,stage\n")
				for i := 0; i < 3; i++ {
					for k, label := range []string{source.steps[0].label, name, source.steps[len(source.steps)-1].label} {
						fmt.Fprintf(&b, "%d,%d,%s\n", i, k+1, label)
					}
				}
				for x, target := range library {
					templates, err := AnalyzeAll([]byte(b.String()), target.code)
					if x == d {
						if err != nil || len(templates) != 1 || templates[0].values.Stages[1] != uint8(j+1) {
							t.Errorf("lost known %s step %q: %v", source.code, name, err)
						}
						continue
					}
					if err != ErrMixed || len(templates) != 0 {
						t.Errorf("%s step %q combined with %s: %v", source.code, name, target.code, err)
					}
				}
			}
		}
	}
	for _, x := range []struct{ header, fields string }{
		{"院区,科室", "x,y"}, {"行业", "医疗设备后勤"},
	} {
		var b strings.Builder
		fmt.Fprintf(&b, "%s,工单号,设备类型,环节,序号\n", x.header)
		for i := 0; i < 3; i++ {
			for j, stage := range []string{"班次交接", "排水复核", "交接归档"} {
				fmt.Fprintf(&b, "%s,%d,排水泵组,%s,%d\n", x.fields, i, stage, j+1)
			}
		}
		if out, err := AnalyzeAll([]byte(b.String()), "auto"); err != ErrMixed || len(out) > 0 {
			t.Errorf("%s silently overrode a complete mining workflow: %v", x.header, err)
		}
	}
}

func TestReviewJSONIdentifiers(t *testing.T) {
	for _, id := range []string{"1.0", "1e0", "1e+00", "0.01e2", "-1", "-0", "true", "false"} {
		raw := fmt.Sprintf(`[{"行业":"矿业","工单号":%s}]`, id)
		if templates, err := AnalyzeAll([]byte(raw), "auto"); err != ErrFormat || len(templates) != 0 {
			t.Errorf("invalid identifier %s: %v", id, err)
		}
	}
	for _, industry := range []string{"true", "false"} {
		raw := fmt.Sprintf(`[{"矿区":"x","井筒":"y","行业":%s}]`, industry)
		if templates, err := AnalyzeAll([]byte(raw), "auto"); err != ErrUnsupported || len(templates) != 0 {
			t.Errorf("ignored explicit industry %s: %v", industry, err)
		}
	}
	// Adjacent integer IDs above IEEE 754's exact range must remain distinct.
	// An export mixing strings and integer tokens for the same ID must not
	// count it twice, even when the string has surrounding whitespace.
	const three = `[{"工单号":0,"设备类型":"矿卡","备注":true},
        {"工单号":9007199254740992,"设备类型":"矿卡"},
        {"工单号":9007199254740993,"设备类型":"矿卡"}]`
	if got, err := Analyze([]byte(three), "auto"); err != nil || got.values.Assets == 0 {
		t.Fatalf("lossy integer conversion: %v", err)
	}
	two := strings.Replace(three, "9007199254740993", `" 9007199254740992 "`, 1)
	if _, err := Analyze([]byte(two), "auto"); err != ErrWeak {
		t.Fatalf("case counted twice: %v", err)
	}
}

// One industry field plus two jointly trusted workflows, each below a
// two-thirds majority, is sufficient even when no equipment was provided.
func TestReviewJointWorkflowSupport(t *testing.T) {
	const head = "矿区,工单号,序号,环节\n"
	var rows strings.Builder
	rows.WriteString(head)
	for i := 0; i < 6; i++ {
		check := []string{"排水复核", "运输交接"}[i/3]
		for j, s := range []string{"班次交接", check, "交接归档"} {
			fmt.Fprintf(&rows, "x,id%d,%d,%s\n", i, j+1, s)
		}
	}
	all, err := AnalyzeAll([]byte(rows.String()), "auto")
	if err != nil || len(all) != 2 {
		t.Fatal("lost equally supported workflows", err)
	}
	for i, tpl := range all {
		if !tpl.values.Partitioned || tpl.values.Assets != 0 || tpl.values.Basis != supported || tpl.Choice(i + 1).Steps[1] != []string{"排水复核", "运输交接"}[i] {
			t.Error("wrong branch", i, tpl.Choice(i+1))
		}
	}
}

func TestReviewDedicatedStepsAndAliases(t *testing.T) {
	for _, alias := range []string{"矿石输送线", "矿石输送机", "自卸矿车", "矿井提升设备", "采矿挖掘机", "mining shovel", "haul truck"} {
		raw := []byte("院区,科室,设备类型\nx,y," + alias)
		if all, err := AnalyzeAll(raw, "auto"); err != ErrMixed || len(all) > 0 {
			t.Errorf("ignored industry-specific equipment %q: %v", alias, err)
		}
	}
	for _, x := range []struct {
		a, b string
		ok   bool
	}{
		{"排水复核", "运输交接", false}, {"通风复核", "排水复核", false},
		{"采装复核", "运输交接", true}, {"设备巡检", "排水复核", true},
	} {
		var b strings.Builder
		b.WriteString("行业,工单号,步骤号,环节\n")
		for i := 0; i < 3; i++ {
			for j, s := range []string{"班次交接", x.a, x.b, "交接归档"} {
				fmt.Fprintf(&b, "矿业,%d,%d,%s\n", i, j+1, s)
			}
		}
		raw := b.String()
		all, err := AnalyzeAll([]byte(raw), "auto")
		if !x.ok {
			if err != ErrConflict || len(all) > 0 {
				t.Errorf("no possible equipment for %s + %s: %v", x.a, x.b, err)
			}
			continue
		}
		if err != nil || len(all) != 1 || all[0].values.Stages == (route{}) {
			t.Fatalf("lost compatible path %s + %s: %v", x.a, x.b, err)
		}
		// The alias '归档' also occurs in other sectors. A duplicate must
		// not void a correct mining event when those sectors disagree.
		for _, s := range []string{"矿业,0,4,归档\n", "矿业,0,1,交接班\n"} {
			again, err := AnalyzeAll([]byte(raw+s), "auto")
			if err != nil || !reflect.DeepEqual(again, all) {
				t.Errorf("duplicate alias changed result: %v", err)
			}
		}
		if x.a == "设备巡检" {
			again, err := AnalyzeAll([]byte(raw+"矿业,0,2,巡检\n"), "auto")
			if err != nil || !reflect.DeepEqual(again, all) {
				t.Errorf("ambiguous duplicate changed result: %v", err)
			}
		}
	}
}
