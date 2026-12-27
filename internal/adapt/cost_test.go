package adapt

import (
	"bytes"
	"fmt"
	"testing"
)

// Fixed 4,096-event table exercises the row cap. No source is required
// outside this repository. All 1,024 keys represent synthetic work orders.
func largeInput() []byte {
	var b bytes.Buffer
	b.WriteString("矿区,井下区域,工单号,设备类型,环节,序号,班次,附件数,备注\n")
	for id := 0; id < 1024; id++ {
		for k, action := range []string{"交接班", "设备巡检", "排水巡检", "归档"} {
			fmt.Fprintf(&b, "甲,乙,TRAINING-%04d,井下排水泵,%s,%d,%s,%d,只用作合成计时\n", id, action, k+1, []string{"早班", "夜班"}[id%2], 13+id%4)
		}
	}
	return b.Bytes()
}
func TestLargestTable(t *testing.T) {
	raw := largeInput()
	a, e := AnalyzeAll(raw, "auto")
	if e != nil || len(a) != 1 || a[0].values.Load != 3 || a[0].values.Shifts != 2 || a[0].values.Stages != (route{1, 2, 4, 8}) {
		t.Fatal(e)
	}
	if _, e = Assemble(a, 1); e != nil {
		t.Fatal(e)
	}
	t.Logf("input bytes %d, template only stores category codes", len(raw))
}

func BenchmarkAdapt(b *testing.B) {
	for _, src := range []struct {
		name  string
		input []byte
	}{
		{"fields", sample(b, "mine-fields.json")},
		{"drainage", sample(b, "mine-drainage.csv")},
		{"two-flows", sample(b, "mine-branches.csv")},
		{"same-order", sample(b, "mine-loads.csv")},
		{"4096-rows", largeInput()},
	} {
		templates, e := AnalyzeAll(src.input, "auto")
		if e != nil {
			b.Fatal(e)
		}
		b.Run(src.name+"/read", func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(src.input)))
			for n := 0; n < b.N; n++ {
				if _, err := AnalyzeAll(src.input, "auto"); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(src.name+"/render", func(b *testing.B) {
			b.ReportAllocs()
			for n := 0; n < b.N; n++ {
				if _, err := Assemble(templates, 1); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(src.name+"/combined", func(b *testing.B) {
			b.ReportAllocs()
			for n := 0; n < b.N; n++ {
				a, e := AnalyzeAll(src.input, "auto")
				if e != nil {
					b.Fatal(e)
				}
				if _, err := Assemble(a, 1); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
