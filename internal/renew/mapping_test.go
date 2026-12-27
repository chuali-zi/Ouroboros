package renew

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// Encode the existing eight-flow fixture without changing order boundaries.
// A larger codebook adds valid unused synonyms. These must be checked on
// import without affecting the synthetic rules.
func fullCodes(t testing.TB, size int) ([]byte, []byte) {
	t.Helper()
	cols := map[string]string{
		"行业": "domain", "工单号": "ref", "设备类型": "class", "环节": "activity_code",
		"事件序号": "order_no", "附件数": "units", "班次": "crew",
	}
	values := map[string]map[string]string{
		"行业":   {"K1": "矿业"},
		"设备类型": {"A01": "排水泵组", "A02": "矿用运输车", "A03": "通风机组", "A04": "采装设备"},
		"环节":   {"S00": "班次交接", "S01": "设备巡检", "S02": "排水复核", "S03": "运输交接", "S04": "通风复核", "S05": "采装复核", "S06": "交接归档"},
		"班次":   {"D": "早班", "N": "夜班"},
	}
	repl := make([]string, 0)
	for name, code := range cols {
		repl = append(repl, name, code)
	}
	// The header and values occupy separate sections, e.g. 班次 and 班次交接.
	first, rest, ok := bytes.Cut(fullEvents(), []byte("\n"))
	if !ok {
		t.Fatal("no header")
	}
	header := strings.NewReplacer(repl...).Replace(string(first))
	repl = nil
	for _, table := range values {
		for code, label := range table {
			repl = append(repl, label, code)
		}
	}
	for i := len(repl) / 2; i < size; i++ {
		values["环节"][fmt.Sprintf("X%03d", i)] = "设备巡检"
	}
	profile, err := json.Marshal(map[string]any{"schema": "ouroboros-mapping-v1", "scope": "global", "columns": cols, "codes": values})
	if err != nil {
		t.Fatal(err)
	}
	return []byte(header + "\n" + strings.NewReplacer(repl...).Replace(string(rest))), profile
}

func TestMappedRenewal(t *testing.T) {
	full := fullEvents()
	first, old := prepare(t, full, Options{Events: true})
	for _, n := range []int{14, 256} {
		raw, book := fullCodes(t, n)
		for _, v := range []int{0, 2} {
			want, plain, err := Run(full, old, Options{Events: true, Variant: v})
			got, out, e := Run(raw, old, Options{Events: true, Variant: v, Mapping: book, Expect: first.CandidateSHA})
			if err != nil || e != nil || !got.Exportable || !equal(plain, out) || !reflect.DeepEqual(want, got) {
				t.Fatal("mapping changed batch", n, v, err, e)
			}
		}
	}
	for _, opt := range []Options{
		{Mapping: example(t, "intake/mine-mapping.json")},
		{Mapping: []byte{}, Events: true},
		{Mapping: []byte(`{}`), Events: true},
		{Mapping: []byte(`{"schema":"test"}`), Events: true},
	} {
		r, z, e := Run(full, old, opt)
		if e == nil || !reflect.DeepEqual(r, Report{}) || z != nil {
			t.Fatal("mapping bypassed")
		}
	}
	if fingerprint(old) != first.CandidateSHA {
		t.Fatal("old mutated")
	}
}

func BenchmarkMapping(b *testing.B) {
	small := example(b, "intake/mine-sequence.csv")
	coded, book := fullCodes(b, 14)
	_, extra := fullCodes(b, 256)
	full := fullEvents()
	for _, task := range []struct {
		name                   string
		baseline, raw, profile []byte
	}{
		{"three_direct", small, small, nil},
		{"three_mapped", small, example(b, "intake/mine-codes.csv"), example(b, "intake/mine-mapping.json")},
		{"full_direct", full, full, nil},
		{"full_mapped", full, coded, book},
		{"full_256", full, coded, extra},
	} {
		before, old := prepare(b, task.baseline, Options{Events: true})
		b.Run(task.name, func(b *testing.B) {
			b.ReportAllocs()
			o := Options{Events: true, Mapping: task.profile, Expect: before.CandidateSHA}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r, files, e := Run(task.raw, old, o)
				if e != nil || r.Status != "same" || !r.Exportable || r.CandidateSHA != before.CandidateSHA || len(files) != len(old) {
					b.Fatal(e, r.Status)
				}
			}
			b.ReportMetric(float64(len(task.profile)), "book-B/op")
			b.ReportMetric(float64(len(task.raw)), "data-B/op")
			b.ReportMetric(float64(len(before.After)), "flows/op")
		})
	}
}
