package adapt

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
)

func TestSilentDropIsFlaggedOutsideScenario(t *testing.T) {
	rows, err := csv.NewReader(bytes.NewReader(sample(t, "mine-branches.csv"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	base, err := AnalyzeAll(sample(t, "mine-branches.csv"), "auto")
	if err != nil {
		t.Fatal(err)
	}
	want, err := base[0].Render(1)
	if err != nil || len(want.Report.ReviewNotes) > 0 {
		t.Fatal(err, want.Report.ReviewNotes)
	}
	for _, test := range []struct {
		set  func([]string)
		note string
	}{
		{func(x []string) { x[2] = "" }, "无法关联"},
		{func(x []string) { x[4] = "UNKNOWN" }, "部分工单"},
	} {
		var b bytes.Buffer
		w := csv.NewWriter(&b)
		if err := w.Write(rows[0]); err != nil {
			t.Fatal(err)
		}
		for _, row := range rows[1:] {
			x := append([]string(nil), row...)
			if x[3] == "矿用自卸车" {
				test.set(x)
			}
			if err := w.Write(x); err != nil {
				t.Fatal(err)
			}
		}
		w.Flush()
		if err := w.Error(); err != nil {
			t.Fatal(err)
		}
		got, err := Generate(b.Bytes(), Options{})
		if err != nil || !bytes.Equal(got.Scenario, want.Scenario) || len(got.Report.ReviewNotes) != 1 || !strings.Contains(got.Report.ReviewNotes[0], test.note) {
			t.Fatalf("wanted an unchanged scene and one %q note, got %v %v", test.note, got.Report.ReviewNotes, err)
		}
	}
	header, err := Generate(sample(t, "mine-fields.json"), Options{})
	if err != nil || len(header.Report.ReviewNotes) != 2 || bytes.Contains(header.Scenario, []byte("请核对")) {
		t.Fatal("industry defaults are not explicit or entered guest config", err)
	}
}
