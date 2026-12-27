package reviewpair_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/reviewpair"
	"github.com/chuali-zi/Ouroboros/internal/rotation"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func check(t *testing.T, scenario, report []byte, valid bool) {
	t.Helper()
	before, after := bytes.Clone(scenario), bytes.Clone(report)
	err := reviewpair.Validate(scenario, report)
	if valid && err != nil || !valid && err != reviewpair.ErrPair {
		t.Fatalf("expected valid=%v, got %v", valid, err)
	}
	if !bytes.Equal(before, scenario) || !bytes.Equal(after, report) {
		t.Fatal("validation mutated an input")
	}
}

func review(t *testing.T, out adapt.Output) []byte {
	t.Helper()
	b, err := out.Review()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func render(t *testing.T, body string, options adapt.Options) adapt.Output {
	t.Helper()
	out, err := adapt.Generate([]byte(body), options)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "examples", "adapt", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBuiltInPairs(t *testing.T) {
	for _, test := range []struct {
		file  string
		flows int
	}{
		{"mine-branches.csv", 2}, {"mine-loads.csv", 2},
		{"mine-drainage.csv", 1}, {"mine-haulage.csv", 1},
		{"warehouse.csv", 1}, {"equipment.json", 1}, {"factory.csv", 1},
	} {
		t.Run(test.file, func(t *testing.T) {
			flows, err := adapt.AnalyzeAll(fixture(t, test.file), "auto")
			if err != nil || len(flows) != test.flows {
				t.Fatal("unexpected flows", len(flows), err)
			}
			var prior []byte
			for _, variant := range []int{1, 2, 9999} {
				bundle, err := adapt.Assemble(flows, variant)
				if err != nil {
					t.Fatal(err)
				}
				for i, profile := range bundle.Profiles {
					check(t, profile, bundle.Reviews[i], true)
					check(t, profile, bundle.Index, false)
					if prior != nil {
						check(t, profile, prior, false)
					}
					prior = bundle.Reviews[i]
				}
			}
		})
	}
	fields := render(t, string(fixture(t, "mine-fields.json")), adapt.Options{})
	check(t, fields.Scenario, review(t, fields), false)
	check(t, fields.Scenario, fixture(t, "mixed-fields.json"), false)
}

// A small synthetic event table. There is no sample reader or original
// table at the validation boundary.
func cases(objects []string, quantity string, shifts, path []string) string {
	var b strings.Builder
	b.WriteString("行业,工单号,设备类型,环节,环节序号,附件数,班次\n")
	id := 0
	for _, obj := range objects {
		for _, shift := range shifts {
			for k := 0; k < 3; k++ {
				id++
				for n, phase := range path {
					fmt.Fprintf(&b, "矿业,%d,%s,%s,%d,%s,%s\n", id, obj, phase, 10*(n+1), quantity, shift)
				}
			}
		}
	}
	return b.String()
}

func TestLoadsAndShifts(t *testing.T) {
	objects := []string{"矿卡", "排水泵", "风机", "皮带机", "破碎机", "提升机", "电铲"}
	for _, shifts := range [][]string{{""}, {"白班", "晚班"}, {"日班", "中班", "夜班"}} {
		var standard adapt.Output
		for _, quantity := range []string{"", "1", "9", "21"} {
			raw := cases(objects, quantity, shifts, []string{"交接班", "巡检", "归档"})
			out := render(t, raw, adapt.Options{Variant: 17})
			check(t, out.Scenario, review(t, out), true)
			if quantity == "" {
				standard = out
			}
			if quantity == "9" {
				// The two load labels describe different source decisions
				// with the same encoded rates. Both reports are possible.
				if !bytes.Equal(out.Scenario, standard.Scenario) || out.Report.Load == standard.Report.Load {
					t.Fatal("unexpected inventory representation")
				}
				check(t, standard.Scenario, review(t, out), true)
			}
		}
	}
}

func TestFallbackAndObservedDefaultOrder(t *testing.T) {
	body := cases([]string{""}, "", []string{""}, []string{"交接班", "巡检", "检修", "归档"})
	observed := render(t, body, adapt.Options{})
	base := render(t, "行业,工单号\n矿业,1\n矿业,2\n", adapt.Options{})
	if !bytes.Equal(observed.Scenario, base.Scenario) || observed.Report.Process == base.Report.Process {
		t.Fatal("expected the same rules from two different decisions")
	}
	check(t, base.Scenario, review(t, base), false)
	check(t, observed.Scenario, review(t, observed), true)
}

func TestSourceChoices(t *testing.T) {
	// Actual imports yield the four supported identification methods.
	seen := map[string]bool{}
	for _, x := range []struct{ header, prefix, request string }{
		{"行业,", "矿业,", "auto"}, {"矿区,井筒,", "甲,乙,", "auto"},
		{"矿区,", "甲,", "auto"}, {"", "", "mining"},
	} {
		var b strings.Builder
		b.WriteString(x.header + "工单号,环节,序号,设备类型\n")
		for n := 1; n <= 3; n++ {
			for i, stage := range []string{"接班", "巡检", "归档"} {
				fmt.Fprintf(&b, "%s%d,%s,%d,排水泵\n", x.prefix, n, stage, i+1)
			}
		}
		o := render(t, b.String(), adapt.Options{Sector: x.request})
		seen[o.Report.Basis] = true
		check(t, o.Scenario, review(t, o), true)
	}
	if len(seen) != 4 {
		t.Fatal("missing identification method", seen)
	}
}

// Generate all compatible combinations of source-only warnings. A generic
// object has no disclosed class, so it cannot have the incomplete-class note.
func withNotes(t *testing.T, generic, grouped, unlinked, incomplete, omitted bool) adapt.Output {
	t.Helper()
	equipment := "排水泵"
	if generic {
		equipment = ""
	}
	body := cases([]string{equipment}, "", []string{""}, []string{"接班", "巡检", "归档"})
	if unlinked {
		body += "矿业,,,巡检,2,,\n"
	}
	if incomplete {
		body += "矿业,4,其他设备,接班,1,,\n矿业,4,其他设备,巡检,2,,\n矿业,4,其他设备,归档,3,,\n"
	}
	if omitted {
		body += "矿业,5,,接班,1,,\n"
	}
	if grouped {
		for i := 6; i <= 8; i++ {
			body += fmt.Sprintf("矿业,%d,矿卡,接班,1,,\n矿业,%d,矿卡,运输交接,2,,\n矿业,%d,矿卡,归档,3,,\n", i, i, i)
		}
	}
	flows, err := adapt.AnalyzeAll([]byte(body), "auto")
	if err != nil || (len(flows) == 2) != grouped {
		t.Fatal("unexpected grouping", err, len(flows))
	}
	out, err := flows[0].Render(1)
	if err != nil {
		t.Fatal(err)
	}
	want := 0
	for _, flag := range []bool{generic, unlinked, incomplete, omitted} {
		if flag {
			want++
		}
	}
	if len(out.Report.ReviewNotes) != want || (len(out.Report.Summary) == 3) != grouped {
		t.Fatal("unexpected source decision", out.Report)
	}
	return out
}

func TestNoteCombinations(t *testing.T) {
	for mask := 0; mask < 32; mask++ {
		generic, incomplete := mask&1 != 0, mask&2 != 0
		if generic && incomplete {
			continue
		}
		out := withNotes(t, generic, mask&4 != 0, mask&8 != 0, incomplete, mask&16 != 0)
		check(t, out.Scenario, review(t, out), true)
	}
}

func canonical(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

func TestRewrittenSceneWithUpdatedID(t *testing.T) {
	original := render(t, string(fixture(t, "mine-drainage.csv")), adapt.Options{})
	for name, edit := range map[string]func(*scene.Profile){
		"heading":       func(p *scene.Profile) { p.Title = "受控样例以外的名称" },
		"site":          func(p *scene.Profile) { p.Site = "合成校验地点" },
		"seed":          func(p *scene.Profile) { p.Seed++ },
		"industry":      func(p *scene.Profile) { p.Version = "fit-medical-v1" },
		"line":          func(p *scene.Profile) { p.Lines[1] = "另一组" },
		"line alias":    func(p *scene.Profile) { p.Lines = []string{"排水泵 · 甲组", "排水泵 · 乙组"} },
		"custom lines":  func(p *scene.Profile) { p.Lines = []string{"自定义 · 甲组", "自定义 · 乙组"} },
		"stage alias":   func(p *scene.Profile) { p.Stages[0].Title = "接班" },
		"stage note":    func(p *scene.Profile) { p.Stages[0].Note = "合成校验文字" },
		"check":         func(p *scene.Profile) { p.Stages[1].Checks[0] = "任意标签" },
		"evidence":      func(p *scene.Profile) { p.Stages[2].Checks[1] = "任意单据" },
		"station":       func(p *scene.Profile) { p.Trail.Stations[0] = "另一工位" },
		"followup":      func(p *scene.Profile) { p.Followup.Checks[0].Label = "任意复查" },
		"followup note": func(p *scene.Profile) { p.Followup.Checks[1].Note = "其他文字" },
	} {
		t.Run(name, func(t *testing.T) {
			var p scene.Profile
			if err := json.Unmarshal(original.Scenario, &p); err != nil {
				t.Fatal(err)
			}
			edit(&p)
			raw := canonical(t, p)
			observer, err := rotation.Compile(raw)
			if err != nil {
				t.Fatal("fixture must pass structural checks", err)
			}
			r := original.Report
			r.Scenario = observer.Plan().Profile
			check(t, raw, canonical(t, r), false)
		})
	}
}

func TestReportFacts(t *testing.T) {
	out := withNotes(t, false, true, true, true, true)
	original := review(t, out)
	check(t, out.Scenario, original, true)
	for name, change := range map[string]func(*adapt.Report){
		"schema":            func(r *adapt.Report) { r.Schema = "other" },
		"industry":          func(r *adapt.Report) { r.Industry = "医疗设备后勤" },
		"code":              func(r *adapt.Report) { r.Code = "medical" },
		"alias code":        func(r *adapt.Report) { r.Code = "矿业" },
		"basis":             func(r *adapt.Report) { r.Basis = "自定义来源" },
		"assets":            func(r *adapt.Report) { r.Assets = "行业通用对象" },
		"process":           func(r *adapt.Report) { r.Process = "行业基础流程" },
		"load":              func(r *adapt.Report) { r.Load = "少量附件" },
		"unknown load":      func(r *adapt.Report) { r.Load = "自定义附件" },
		"shifts":            func(r *adapt.Report) { r.Shifts = "三班交接" },
		"unknown shifts":    func(r *adapt.Report) { r.Shifts = "其他班别" },
		"summary":           func(r *adapt.Report) { r.Summary[1] = "额外文字" },
		"repeated grouping": func(r *adapt.Report) { r.Summary = append([]string{r.Summary[0]}, r.Summary...) },
		"header only":       func(r *adapt.Report) { r.Summary[0] = "仅使用字段名，未读取业务记录。" },
		"missing summary":   func(r *adapt.Report) { r.Summary = nil },
		"free note":         func(r *adapt.Report) { r.ReviewNotes[0] = "任意原文" },
		"repeated note":     func(r *adapt.Report) { r.ReviewNotes = append(r.ReviewNotes, r.ReviewNotes[0]) },
		"note order":        func(r *adapt.Report) { r.ReviewNotes[1], r.ReviewNotes[2] = r.ReviewNotes[2], r.ReviewNotes[1] },
		"generic asset note": func(r *adapt.Report) {
			r.ReviewNotes = append(r.ReviewNotes, "采用行业通用对象，请核对设备是否适用。")
		},
		"variant below":     func(r *adapt.Report) { r.Variant = 0 },
		"variant above":     func(r *adapt.Report) { r.Variant = 10000 },
		"different variant": func(r *adapt.Report) { r.Variant = 2 },
		"id":                func(r *adapt.Report) { r.Scenario = "0000000000000000" },
		"tickets":           func(r *adapt.Report) { r.Roots++ },
		"documents":         func(r *adapt.Report) { r.Documents-- },
		"example ticket":    func(r *adapt.Report) { r.Example.Ticket = "其他编号" },
		"example asset":     func(r *adapt.Report) { r.Example.Asset = "其他对象" },
		"listed":            func(r *adapt.Report) { r.Example.Listed++ },
		"count":             func(r *adapt.Report) { r.Example.Counts[0]++ },
		"child":             func(r *adapt.Report) { r.Example.Children[0] = "其他派生编号" },
	} {
		t.Run(name, func(t *testing.T) {
			var r adapt.Report
			if err := json.Unmarshal(original, &r); err != nil {
				t.Fatal(err)
			}
			change(&r)
			check(t, out.Scenario, canonical(t, r), false)
		})
	}
	g := withNotes(t, true, false, false, false, false)
	r := g.Report
	r.ReviewNotes = append([]string{out.Report.ReviewNotes[1]}, r.ReviewNotes...)
	check(t, g.Scenario, canonical(t, r), false)
	r.ReviewNotes = nil
	check(t, g.Scenario, canonical(t, r), false)
}

func TestCanonicalBytesAndLimits(t *testing.T) {
	out := withNotes(t, false, false, false, false, false)
	s, r := out.Scenario, review(t, out)
	check(t, s, r, true)
	for _, sceneFile := range []bool{true, false} {
		valid := r
		if sceneFile {
			valid = s
		}
		for _, bad := range [][]byte{
			nil, []byte("null"), []byte("[]"), []byte("PRIVATE-FIXTURE"),
			append(bytes.Clone(valid), '\n'), valid[:len(valid)-1],
			bytes.ReplaceAll(valid, []byte("\n"), []byte("\r\n")),
			bytes.Replace(valid, []byte("{"), []byte("{\n  \"extra\": \"PRIVATE-FIXTURE\","), 1),
			append(bytes.Clone(valid), valid...), bytes.Repeat([]byte(" "), 32<<10+1),
		} {
			if sceneFile {
				check(t, bad, r, false)
			} else {
				check(t, s, bad, false)
			}
		}
	}
	for from, to := range map[string]string{
		"\"variant\": 1": "\"variant\": 1, \"variant\": 1",
		"\"basis\"":      "\"Basis\"",
		"\"example\": {": "\"example\": {\"extra\": \"PRIVATE-FIXTURE\",",
		"\"summary\": [": "\"review_notes\": [], \"summary\": [",
		"\"schema\":":    "\"schema\" :",
	} {
		bad := bytes.Replace(r, []byte(from), []byte(to), 1)
		if bytes.Equal(r, bad) {
			t.Fatal("test replacement not found", from)
		}
		check(t, s, bad, false)
	}
}
