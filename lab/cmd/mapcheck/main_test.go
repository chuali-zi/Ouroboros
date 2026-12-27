package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func casesByID(t *testing.T) map[string]trial {
	t.Helper()
	pub, timed, err := public(filepath.Join("..", "..", "..", "examples", "intake"))
	if err != nil {
		t.Fatal(err)
	}
	rows := design(pub, timed)
	if !reflect.DeepEqual(rows, design(pub, timed)) {
		t.Fatal("fixture construction mutated a shared input")
	}
	cases := map[string]trial{}
	pairs, written := 0, 0
	for _, r := range rows {
		if r.check() != nil || cases[r.id].id != "" || r.condition == "" {
			t.Fatal("invalid condition", r.id)
		}
		if r.base != "" && (cases[r.base].id == "" || !cases[r.base].write()) {
			t.Fatal("invalid base", r.id)
		}
		if r.paired() {
			pairs++
			if r.write() {
				written++
			}
		}
		cases[r.id] = r
	}
	if len(cases) != 63 || pairs != 25 || written != 19 {
		t.Fatal("matrix unexpectedly changed", len(cases), pairs, written)
	}
	return cases
}

func TestInputsAndLimits(t *testing.T) {
	cases := casesByID(t)
	if len(cases["E07"].config) != (64<<10)+1 || !json.Valid([]byte(cases["E07"].config)) {
		t.Fatal("file size control")
	}
	for name, n := range map[string]int{"A16": 256, "E06": 257} {
		var m mapping
		if err := json.Unmarshal([]byte(cases[name].config), &m); err != nil {
			t.Fatal(err)
		}
		total := 0
		for _, words := range m.Codes {
			total += len(words)
		}
		if total != n {
			t.Fatal("wrong code count", name, total)
		}
	}
	for name, n := range map[string]int{"A15": 128, "E01": 129, "E02": 129} {
		var m mapping
		if err := json.Unmarshal([]byte(cases[name].config), &m); err != nil {
			t.Fatal(err)
		}
		maximum := len(m.Columns["环节"])
		for code := range m.Codes["环节"] {
			maximum = max(maximum, len(code))
		}
		if maximum != n {
			t.Fatal("wrong UTF-8 boundary", name, maximum)
		}
	}
	if cases["B08"].input != cases["A17"].input || cases["B08"].plain == cases["A17"].plain || cases["B08"].config == cases["A17"].config {
		t.Fatal("the codebook alone must change the meaning of B08")
	}
	rows := readTable(cases["B05"].plain)
	counts := map[string]bool{}
	for _, row := range rows[1:] {
		if row[5] != "" {
			counts[row[1]] = true
		}
	}
	if len(counts) != 4 || len(rows) != 25 {
		t.Fatal("B05 needs four supported orders out of six")
	}
	if !strings.Contains(cases["C20"].input, "井下泵站") || !strings.Contains(cases["C21"].input, "医疗设备类型") {
		t.Fatal("missing extended industry clues")
	}
}

func TestInspectZIP(t *testing.T) {
	const (
		scene  = `{"lines":["矿用运输车 · 甲组","矿用运输车 · 乙组"],"stages":[{"title":"班次交接"},{"title":"运输交接"},{"title":"交接归档"}]}`
		review = `{"industry":"矿业","load":"少量附件","shifts":"通用交接","variant":1}`
		// The independent expected stream has review first in lexical order.
		batch = "ef256baae3b3bde392b679732ff9a9032d19f55c3c41a404903f365df8487eab"
	)
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for i, name := range []string{"scenario.json", "review.json"} {
		file, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = file.Write([]byte([]string{scene, review}[i])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	f := flow{Industry: "矿业", Equipment: []string{"矿用运输车"}, Stages: []string{"班次交接", "运输交接", "交接归档"}, Load: "少量附件", Shifts: "通用交接", Variant: 1, Scene: digest(scene), Review: digest(review)}
	p := report{Batch: batch, After: []flow{f}}
	if err := inspect(b.String(), p); err != nil {
		t.Fatal(err)
	}
	p.Batch = digest(b.String())
	if inspect(b.String(), p) == nil {
		t.Fatal("outer ZIP digest confused with batch digest")
	}
	p.Batch = batch
	p.After[0].Review = digest(scene)
	if inspect(b.String(), p) == nil {
		t.Fatal("wrong review hash was accepted")
	}
	p.After[0] = f
	p.After[0].Load = "常规附件"
	if inspect(b.String(), p) == nil {
		t.Fatal("incorrect business evidence was accepted")
	}
}

func TestRejectionCannotExposeValuesOrWrite(t *testing.T) {
	condition := trial{status: "invalid", mode: "mapped"}
	for _, bad := range []struct{ diagnostic, file, problem string }{
		{"不符合字段规范", "", ""},
		{"MC-UNKNOWN", "", "source marker"},
		{"DEMO-01", "", "source marker"},
		{"", "", "diagnostic"},
		{"不符合字段规范", "unexpected.zip", "export"},
	} {
		o := observation{code: 1, zip: bad.file}
		o.analyze(condition, bad.diagnostic, observation{})
		if bad.problem == "" && len(o.problems) != 0 || bad.problem != "" && !slices.Contains(o.problems, bad.problem) {
			t.Fatal("missing rejection or privacy check", bad, o.problems)
		}
	}
}
