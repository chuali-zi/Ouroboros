package change

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
)

func capture(t *testing.T, name string, v int) []Shape {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "adapt", name))
	if err != nil {
		t.Fatal(err)
	}
	a, e := adapt.AnalyzeAll(raw, "auto")
	clear(raw)
	if e != nil {
		t.Fatal(e)
	}
	batch, e := adapt.Assemble(a, v)
	if e != nil {
		t.Fatal(e)
	}
	shapes, e := Capture(batch)
	if e != nil {
		t.Fatal(e)
	}
	if len(shapes) != len(a) {
		t.Fatal("lost a workflow")
	}
	for i := range batch.Reviews {
		clear(batch.Reviews[i])
		clear(batch.Profiles[i])
	}
	data, _ := json.Marshal(shapes)
	for _, term := range []string{"SYNTHETIC", "演练员工", "CASE-DEMO", "PRIVATE", "W-", "EXAMPLE-", "工单号", "@example.invalid"} {
		if strings.Contains(string(data), term) {
			t.Fatalf("unexpected original or ticket data: %s", term)
		}
	}
	return shapes
}

func TestCompareBatches(t *testing.T) {
	baseline := capture(t, "mine-branches.csv", 1)
	again := capture(t, "mine-branches.csv", 2)
	same := Compare(baseline, []Shape{baseline[1], baseline[0]})
	if len(same) != 2 || same[0].Previous != 2 || same[1].Previous != 1 || same[1].Status != "规则一致" {
		t.Fatal(same)
	}
	changed := Compare(baseline, again)
	if len(changed) != 2 || changed[0].Status != "仅更换合成批次" || changed[1].Status != changed[0].Status {
		t.Fatal(changed)
	}
	different := Compare(baseline, capture(t, "mine-loads.csv", 1))
	if len(different) != 2 || different[0].Status != "业务规则变动" || different[1].Status != different[0].Status {
		t.Fatal(different)
	}
	one := Compare(baseline, capture(t, "mine-drainage.csv", 1))
	if len(one) != 2 || one[0].Status != "业务规则变动" || one[1].Status != "本批未见" || one[1].Current != 0 || !strings.Contains(strings.Join(one[0].Details, " "), "检修复查") {
		t.Fatal(one)
	}
	foreign := Compare(baseline, capture(t, "equipment.json", 1))
	if len(foreign) != 3 || foreign[0].Status != "本批新增" || foreign[0].Previous != 0 || foreign[2].Status != "本批未见" {
		t.Fatal(foreign)
	}
	header := capture(t, "mine-fields.json", 1)
	if got := Compare(header, baseline); len(got) != 3 || got[0].Previous != 0 {
		t.Fatal(got)
	}
	if x, e := Capture(adapt.Collection{}); x != nil || e == nil {
		t.Fatal("cannot capture missing profiles")
	}
}
func TestRefuseToGuessAmongDuplicateRoutes(t *testing.T) {
	current := capture(t, "mine-loads.csv", 1)
	old := current[0]
	old.Object = "通风机组"
	d := Compare([]Shape{old}, current)
	if len(d) != 3 || d[0].Previous != 0 || d[1].Previous != 0 || d[2].Current != 0 || d[0].Status != "对应关系待核" {
		t.Fatal(d)
	}
	if x := Compare(current, nil); x != nil {
		t.Fatal("an error must not look like removal")
	}
}
func TestReviewBasisIndependentOfSynthesis(t *testing.T) {
	a := capture(t, "mine-branches.csv", 1)
	b := a[1]
	b.notes = "有未关联的行"
	got := Compare(a[1:], []Shape{b})
	if len(got) != 1 || got[0].Status != "复核依据变动" {
		t.Fatal(got)
	}
}
