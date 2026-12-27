package renew

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/renewio"
)

func TestSensitivityOnEquivalentBatches(t *testing.T) {
	thin, thick := example(t, "intake/mine-nine.csv"), example(t, "intake/mine-twelve.csv")
	first, z := prepare(t, thin, Options{Events: true})
	second, other := prepare(t, thick, Options{Events: true})
	if !reflect.DeepEqual(first, second) || !equal(z, other) || len(z) != 5 {
		t.Fatal("full samples differ")
	}
	legacy, _ := json.Marshal(first)
	if bytes.Contains(legacy, []byte("sensitivity")) {
		t.Fatal("changed default schema")
	}
	for _, old := range []renewio.Files{nil, z} {
		for _, variant := range []int{0, 9999} {
			opts := Options{Events: true, Variant: variant}
			expected, bytesWithout, err := Run(thin, old, opts)
			if err != nil || !expected.Exportable {
				t.Fatal(err)
			}
			opts.Sensitivity = true
			check, files, e := Run(thin, old, opts)
			want := Sensitivity{State: "changed", Paths: true, Shifts: true, Evidence: true}
			if e != nil || check.Exportable || files != nil || check.Status != "review" || len(check.Reasons) != 3 ||
				check.Sensitivity == nil || *check.Sensitivity != want || check.CandidateSHA != expected.CandidateSHA ||
				!reflect.DeepEqual(check.After, expected.After) || !reflect.DeepEqual(check.Matches, expected.Matches) {
				t.Fatal(e, check.Status, check.Sensitivity)
			}
			stable, files, e := Run(thick, old, opts)
			if e != nil || !equal(files, bytesWithout) || !reflect.DeepEqual(stable.Sensitivity, &Sensitivity{State: "stable"}) {
				t.Fatal(e, stable.Sensitivity)
			}
			stable.Sensitivity = nil
			if !reflect.DeepEqual(stable, expected) {
				t.Fatal("unexpected change to full report")
			}
		}
	}
	if fingerprint(z) != first.CandidateSHA {
		t.Fatal("old batch changed")
	}
}

func TestSensitivityOpaque(t *testing.T) {
	coded, book := example(t, "intake/mine-codes.csv"), example(t, "intake/mine-mapping.json")
	r0, files, e := Run(coded, nil, Options{Events: true, Mapping: book, Sensitivity: true})
	if e != nil || files != nil || r0.Sensitivity == nil || !r0.Sensitivity.Insufficient {
		t.Fatal(r0.Sensitivity, e)
	}
	for _, name := range []string{"sequence", "time"} {
		raw := example(t, "intake/mine-"+name+".csv")
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		slices.Reverse(lines[1:])
		changed := strings.NewReplacer("DEMO-", "PRIVATE-", "甲", "SECRET", "矿用运输车", "矿卡").Replace(strings.Join(lines, "\n"))
		for _, src := range [][]byte{raw, []byte(changed)} {
			got, out, e := Run(src, nil, Options{Events: true, Sensitivity: true})
			if e != nil || out != nil || !reflect.DeepEqual(got, r0) {
				t.Fatal(e, got.Sensitivity, name)
			}
		}
	}
	result, _ := json.Marshal(r0)
	for _, key := range []string{"DEMO", "PRIVATE", "SECRET", "B32", "H7", "动作码", "业别码", "编码域", "2026-", "DEMO-01", "shape", "count"} {
		if bytes.Contains(result, []byte(key)) {
			t.Fatalf("unexpected output for %s", key)
		}
	}
}

func TestSensitivityGates(t *testing.T) {
	input := example(t, "intake/mine-twelve.csv")
	if r, z, e := Run(input, nil, Options{Sensitivity: true}); e != adapt.ErrOption || z != nil || r.Sensitivity != nil {
		t.Fatal("ordinary input accepted")
	}
	opts := Options{Events: true, Sensitivity: true}
	for _, raw := range [][]byte{nil, []byte("LOCAL,DATA"), bytes.ReplaceAll(input, []byte("DEMO-01"), []byte("NaN"))} {
		if r, z, e := Run(raw, nil, opts); e == nil || z != nil || r.Sensitivity != nil {
			t.Fatal("invalid input accepted")
		}
	}
	_, old := prepare(t, example(t, "adapt/mine-branches.csv"), Options{})
	for _, c := range []struct {
		raw    []byte
		before renewio.Files
	}{
		{bytes.ReplaceAll(input, []byte(",早班\n"), []byte(",\n")), nil},
		{input, old},
	} {
		held, _, e := Run(c.raw, c.before, Options{Events: true})
		r, z, err := Run(c.raw, c.before, opts)
		if e != nil || err != nil || z != nil || r.Status != "review" || !reflect.DeepEqual(r.Sensitivity, &Sensitivity{State: "deferred"}) {
			t.Fatal(r.Status, e, err)
		}
		r.Sensitivity = nil
		if !reflect.DeepEqual(held, r) {
			t.Fatal("sensitivity displaced an existing hold")
		}
	}
}

func TestSensitivityLoadAndOrder(t *testing.T) {
	var b strings.Builder
	b.WriteString("行业,工单号,设备类型,环节,事件序号,附件数,班次\n")
	for i, n := range []int{14, 15, 16, 18, 2, 3} {
		for j, stage := range []string{"收货登记", "拣配复核", "发运交接"} {
			fmt.Fprintf(&b, "仓储,W%d,周转箱组,%s,%d,%d,早班\n", i, stage, j+1, n)
		}
	}
	r, z, e := Run([]byte(b.String()), nil, Options{Events: true, Sensitivity: true})
	if e != nil || z != nil || r.Status != "review" || r.Sensitivity == nil || !r.Sensitivity.Load || r.Sensitivity.Paths {
		t.Fatal(e, r.Status, r.Sensitivity)
	}
	// Catalog order is currently fixed. Simulate a future rank change to
	// verify that content-only differences still block an export.
	_, data := prepare(t, example(t, "intake/mine-twelve.csv"), Options{Events: true})
	a, e := inspect(data, false)
	if e != nil {
		t.Fatal(e)
	}
	c := a
	c.digest = "different"
	if d := difference(a, c); d != (Sensitivity{Evidence: true}) {
		t.Fatal(d)
	}
	c.flows = slices.Clone(a.flows)
	c.flows[0], c.flows[1] = c.flows[1], c.flows[0]
	c.flows[0].Index, c.flows[1].Index = 1, 2
	if d := difference(a, c); d != (Sensitivity{Order: true}) {
		t.Fatal(d)
	}
}

// Keep 4,096 events, eight routes and sixteen route/shift combinations.
// Two ways to place an attachment value give 32 distinct event shapes.
// Moving the value on one more order adds the 33rd, with no change to
// the full batch and no bad order.
func shapeBoundary(extra bool) []byte {
	rows := bytes.Split(fullEvents(), []byte("\n"))
	for i := 0; i < 1024; i++ {
		if i/16%2 == 1 {
			rows[1+4*i] = bytes.Replace(rows[1+4*i], []byte(",9,"), []byte(",,"), 1)
		}
	}
	if extra {
		rows[2] = bytes.Replace(rows[2], []byte(",9,"), []byte(",,"), 1)
	}
	return bytes.Join(rows, []byte("\n"))
}

func TestSensitivityBound(t *testing.T) {
	if testing.Short() {
		t.Skip("maximum batch")
	}
	before, z := prepare(t, fullEvents(), Options{Events: true})
	for _, extra := range []bool{false, true} {
		r, out, e := Run(shapeBoundary(extra), z, Options{Events: true, Sensitivity: true})
		if e != nil || r.CandidateSHA != before.CandidateSHA || r.Sensitivity == nil {
			t.Fatal(e, r.Status)
		}
		if extra {
			if r.Status != "review" || out != nil || *r.Sensitivity != (Sensitivity{State: "limited"}) {
				t.Fatal(r.Sensitivity)
			}
		} else if r.Status != "same" || !equal(out, z) || *r.Sensitivity != (Sensitivity{State: "stable"}) {
			t.Fatal(r.Sensitivity)
		}
	}
}

func BenchmarkSensitivity(b *testing.B) {
	codes, profile := fullCodes(b, 256)
	for _, c := range []struct {
		name, state string
		raw, book   []byte
	}{
		{"nine", "changed", example(b, "intake/mine-nine.csv"), nil},
		{"twelve", "stable", example(b, "intake/mine-twelve.csv"), nil},
		{"groups16", "stable", codes, profile},
		{"groups32", "stable", shapeBoundary(false), nil},
		{"groups33", "limited", shapeBoundary(true), nil},
	} {
		before, z := prepare(b, c.raw, Options{Events: true, Mapping: c.book})
		for _, enabled := range []bool{false, true} {
			b.Run(fmt.Sprintf("%s/%v", c.name, enabled), func(b *testing.B) {
				opts := Options{Events: true, Mapping: c.book, Sensitivity: enabled, Expect: before.CandidateSHA}
				allow := !enabled || c.state == "stable"
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					r, out, e := Run(c.raw, z, opts)
					if e != nil || r.Exportable != allow || (out != nil) != allow || r.CandidateSHA != before.CandidateSHA ||
						enabled && (r.Sensitivity == nil || r.Sensitivity.State != c.state) {
						b.Fatal(c.name, r.Status, r.Sensitivity, e)
					}
				}
				b.ReportMetric(float64(len(c.raw)), "input-B/op")
			})
		}
	}
}
