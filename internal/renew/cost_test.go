package renew

import (
	"bytes"
	"fmt"
	"testing"
)

// Exercise both configured limits together: 1,024 four-event orders,
// evenly divided over eight ordered routes. Names and order are entirely
// invented. Every order has a distinct synthetic key.
func fullEvents() []byte {
	var b bytes.Buffer
	b.WriteString("行业,工单号,设备类型,环节,事件序号,附件数,班次\n")
	for i := 0; i < 1024; i++ {
		k := i / 2 % 4
		name := [...]string{"排水泵组", "矿用运输车", "通风机组", "采装设备"}[k]
		step := [...]string{"排水复核", "运输交接", "通风复核", "采装复核"}[k]
		stages := [...]string{"班次交接", "设备巡检", step, "交接归档"}
		if i%2 != 0 {
			stages[1], stages[2] = stages[2], stages[1]
		}
		for _, j := range []int{3, 0, 2, 1} {
			fmt.Fprintf(&b, "矿业,Q%04d,%s,%s,%d,9,%s\n", i, name, stages[j], 100*(j+1), []string{"早班", "夜班"}[i/8%2])
		}
	}
	return b.Bytes()
}

func TestFullEvents(t *testing.T) {
	raw := fullEvents()
	if len(raw) > 1<<20 || bytes.Count(raw, []byte{'\n'}) != 4097 {
		t.Fatal(len(raw))
	}
	r, old := prepare(t, raw, Options{Events: true})
	if len(r.After) != 8 || len(old) != 17 {
		t.Fatal(len(r.After), len(old))
	}
	for _, v := range []int{1, 2} {
		rec, out, e := Run(raw, old, Options{Events: true, Variant: v})
		if e != nil || !rec.Exportable || len(out) != 17 || len(rec.Matches) != 8 {
			t.Fatal(e, rec.Status)
		}
	}
}

func BenchmarkRenew(b *testing.B) {
	set := []struct {
		name   string
		raw    []byte
		events bool
		flows  int
	}{
		{"double", example(b, "adapt/mine-branches.csv"), false, 2},
		{"events", example(b, "intake/mine-time.csv"), true, 1},
		{"maximum", fullEvents(), true, 8},
	}
	for _, s := range set {
		old, z := prepare(b, s.raw, Options{Events: s.events})
		if len(old.After) != s.flows {
			b.Fatal(s.name)
		}
		for _, v := range []int{1, 2} {
			b.Run(fmt.Sprintf("%s/v%d", s.name, v), func(b *testing.B) {
				b.ReportAllocs()
				for n := 0; n < b.N; n++ {
					r, files, e := Run(s.raw, z, Options{Events: s.events, Variant: v, Expect: old.CandidateSHA})
					if e != nil || files == nil || !r.Exportable || len(r.Matches) != s.flows {
						b.Fatal(s.name, e)
					}
				}
				b.ReportMetric(float64(len(s.raw)), "input-B/op")
				b.ReportMetric(float64(s.flows), "flows/op")
			})
		}
	}
}
