package renew

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/intake"
	"github.com/chuali-zi/Ouroboros/internal/renewio"
)

func TestMinimizeMatchesManualProjection(t *testing.T) {
	clean, src := example(t, "intake/mine-twelve.csv"), example(t, "intake/mine-private.csv")
	_, old := prepare(t, clean, Options{Events: true, Variant: 9999})
	_, changed := prepare(t, example(t, "intake/mine-sequence.csv"), Options{Events: true})
	for _, prior := range []renewio.Files{nil, old, changed} {
		for _, variant := range []int{0, 7} {
			for _, guard := range []bool{false, true} {
				opts := Options{Events: true, Variant: variant, Sensitivity: guard}
				before, z, e := Run(clean, prior, opts)
				opts.Minimize = true
				got, w, f := Run(src, prior, opts)
				if e != nil || f != nil || !equal(w, z) || got.Minimization == nil || *got.Minimization != (intake.Minimization{People: true, Contact: true, Notes: true, LocalKeys: true}) {
					t.Fatal(e, f, got.Status, got.Minimization)
				}
				if !got.Exportable && w != nil {
					t.Fatal("invalid release")
				}
				got.Minimization = nil
				if !reflect.DeepEqual(before, got) {
					t.Fatal(before.Status, got.Status)
				}
				raw, _ := json.Marshal(before)
				if bytes.Contains(raw, []byte("minimization")) {
					t.Fatal("changed old report")
				}
			}
		}
	}
	if report, w, e := Run(src, nil, Options{Minimize: true}); e != adapt.ErrOption || w != nil || !reflect.DeepEqual(report, Report{}) {
		t.Fatal("minimize without explicit events")
	}
}

func withSideColumns(raw []byte) []byte {
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	lines[0] = "操作人,电话,内部备注," + lines[0]
	for i := 1; i < len(lines); i++ {
		lines[i] = "SYNTHETIC,LOCAL-ONLY,\"LOCAL,NOTES\"," + lines[i]
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

func BenchmarkMinimize(b *testing.B) {
	small := example(b, "intake/mine-twelve.csv")
	private := example(b, "intake/mine-private.csv")
	large := fullEvents()
	coded, book := fullCodes(b, 256)
	for _, c := range []struct {
		name                string
		clean, raw, profile []byte
		minimize, guard     bool
	}{
		{"twelve_plain", small, small, nil, false, false},
		{"twelve_private", small, private, nil, true, false},
		{"twelve_guard", small, private, nil, true, true},
		{"large_plain", large, large, nil, false, false},
		{"large_private", large, withSideColumns(large), nil, true, false},
		{"large_codes", large, withSideColumns(coded), book, true, false},
		{"large_guard", large, withSideColumns(coded), book, true, true},
	} {
		before, old := prepare(b, c.clean, Options{Events: true})
		b.Run(c.name, func(b *testing.B) {
			opts := Options{Events: true, Mapping: c.profile, Minimize: c.minimize, Sensitivity: c.guard, Expect: before.CandidateSHA}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r, out, e := Run(c.raw, old, opts)
				if e != nil || !r.Exportable || r.Status != "same" || r.CandidateSHA != before.CandidateSHA || !equal(out, old) ||
					c.minimize && (r.Minimization == nil || !r.Minimization.People || !r.Minimization.Contact || !r.Minimization.Notes || !r.Minimization.LocalKeys) ||
					c.guard && (r.Sensitivity == nil || r.Sensitivity.State != "stable") {
					b.Fatal(e, r.Status)
				}
			}
			b.ReportMetric(float64(len(c.raw)), "input-B/op")
		})
	}
}
