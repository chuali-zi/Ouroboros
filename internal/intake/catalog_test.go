package intake

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
)

// Supply the same spelling and three independent complete orders to the
// frozen adapter. Check the resulting actual category and path, not simply
// success: even a successful generic fallback must fail this assertion.
func checkSpelling(t *testing.T, industry, object string, path []string, wantObject string, wantPath []string) {
	t.Helper()
	var body strings.Builder
	for i := 1; i <= 3; i++ {
		for j, v := range path {
			fmt.Fprintf(&body, "%s,%d,%s,%s,%d\n", industry, i, object, v, j+1)
		}
	}
	rows := body.String()
	dense, err := adapt.AnalyzeAll([]byte("行业,工单号,设备类型,环节,序号\n"+rows), "auto")
	if err != nil || len(dense) != 1 {
		t.Fatalf("catalog mismatch %s %s %v %v", industry, object, path, err)
	}
	choice := dense[0].Choice(1)
	if !slices.Equal(choice.Steps, wantPath) || !slices.Equal(choice.Equipment, []string{wantObject}) {
		t.Fatalf("catalog mismatch %s %s %v %+v", industry, object, path, choice)
	}
	got := accepted(t, basic+rows, Quality{true, true})
	if !slices.Equal(got, dense) {
		t.Fatal("projections disagreed", industry, object, path)
	}
}

func TestCatalogCompatibility(t *testing.T) {
	for _, d := range sectors {
		first, middle, last := label(d.stages[0]), label(d.stages[1]), label(d.stages[len(d.stages)-1])
		simple := []string{first, middle, last}
		base := label(d.objects[0])
		for _, name := range strings.Split(d.name, "|") {
			checkSpelling(t, name, base, simple, base, simple)
		}
		for _, group := range d.objects {
			for _, asset := range strings.Split(group, "|") {
				checkSpelling(t, label(d.name), asset, simple, label(group), simple)
			}
		}
		for i, group := range d.stages {
			object := base
			path := slices.Clone(simple)
			pos := 1
			switch i {
			case 0:
				pos = 0
			case len(d.stages) - 1:
				pos = 2
			default:
				path[1] = label(group)
				for _, a := range d.objects {
					if compatible(path[1], label(a)) {
						object = label(a)
						break
					}
				}
			}
			for _, step := range strings.Split(group, "|") {
				input := slices.Clone(path)
				input[pos] = step
				checkSpelling(t, label(d.name), object, input, object, path)
			}
		}
	}
}

func TestMiningConstraintsAgree(t *testing.T) {
	d := sectors[0]
	for _, a := range d.objects {
		for _, s := range d.stages[1 : len(d.stages)-1] {
			text := basic + strings.NewReplacer("矿卡", label(a), "车辆交接", label(s)).Replace(ticket("A")+ticket("B")+ticket("C"))
			dense := strings.NewReplacer("事件序号", "序号", ",100", ",1", ",200", ",2", ",300", ",3").Replace(text)
			_, e := adapt.AnalyzeAll([]byte(dense), "auto")
			_, _, intakeErr := Events([]byte(text))
			if e != intakeErr || (e != nil && e != adapt.ErrConflict) {
				t.Fatal(a, s, e, intakeErr)
			}
		}
	}
}

func TestLoadAndShiftVotesMatch(t *testing.T) {
	for _, n := range []string{"", "0", "4", "5", "12", "13", "1000000"} {
		var rows strings.Builder
		for i := 0; i < 6; i++ {
			for j, stage := range []string{"交接班", "车辆交接", "归档"} {
				load, shift := n, "早班"
				if j == 1 {
					shift = "夜班"
				}
				fmt.Fprintf(&rows, "矿业,%d,矿卡,%s,%d,%s,%s\n", i, stage, j+1, load, shift)
			}
		}
		text := "行业,工单号,设备类型,环节,事件序号,附件数,班次\n" + rows.String()
		want, err := adapt.AnalyzeAll([]byte(strings.Replace(text, "事件序号", "序号", 1)), "auto")
		got := accepted(t, text, Quality{MissingLoad: n == "", MissingShift: true})
		if err != nil || !slices.Equal(want, got) {
			t.Fatalf("load or shift evidence changed for %q", n)
		}
	}
}
