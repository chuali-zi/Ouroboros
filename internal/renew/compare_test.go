package renew

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/renewio"
)

func example(t testing.TB, name string) []byte {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join("../../examples", name))
	if e != nil {
		t.Fatal(e)
	}
	return raw
}
func equal(a, b renewio.Files) bool { return maps.EqualFunc(a, b, bytes.Equal) }

func prepare(t testing.TB, raw []byte, opt Options) (Report, renewio.Files) {
	t.Helper()
	r, z, e := Run(raw, nil, opt)
	if e != nil || !r.Exportable || r.Status != "initial" || len(z) == 0 || r.CandidateSHA != fingerprint(z) || r.BaselineSHA != "" || len(r.Before) != 0 || len(r.Matches) != len(r.After) {
		t.Fatal(e, r)
	}
	return r, z
}

func TestIndustryMatrix(t *testing.T) {
	names := []string{"mine-branches.csv", "mine-loads.csv", "mine-drainage.csv", "mine-haulage.csv", "factory.csv", "warehouse.csv", "equipment.json"}
	var raw [][]byte
	for _, s := range names {
		raw = append(raw, example(t, "adapt/"+s))
	}
	for i, source := range raw {
		old, z := prepare(t, source, Options{Variant: 77})
		for j, in := range raw {
			r, out, e := Run(in, z, Options{Expect: old.CandidateSHA})
			if e != nil || r.BaselineSHA != old.CandidateSHA || !slices.EqualFunc(r.Before, old.After, func(a, b Flow) bool { return a.ReviewSHA == b.ReviewSHA && a.ScenarioSHA == b.ScenarioSHA }) {
				t.Fatal(i, j, e)
			}
			if i == j {
				if r.Status != "same" || !r.Exportable || !equal(z, out) || r.CandidateSHA != r.BaselineSHA || r.After[0].Variant != 77 {
					t.Fatal(names[i], r)
				}
				continue
			}
			if r.Status != "review" || r.Exportable || out != nil || len(r.Reasons) == 0 {
				t.Fatal(names[i], names[j], r)
			}
			if r.Before[0].Industry != r.After[0].Industry {
				for _, m := range r.Matches {
					if m.From > 0 && m.To > 0 {
						t.Fatal("cross-industry match", m)
					}
				}
			}
		}
		changed, next, e := Run(source, z, Options{Variant: 9999})
		if e != nil || changed.Status != "variant" || !changed.Exportable || changed.CandidateSHA == old.CandidateSHA {
			t.Fatal(i, changed, e)
		}
		for _, x := range changed.Matches {
			if x.Verdict != "variant" || x.From != x.To || len(x.Changes) == 0 {
				t.Fatal(i, x)
			}
		}
		back, out, e := Run(source, next, Options{Variant: 77})
		if e != nil || back.Status != "variant" || !equal(out, z) || fingerprint(z) != old.CandidateSHA {
			t.Fatal(i, back, e)
		}
	}
}

func TestFewerLinesDoNotMoveApproval(t *testing.T) {
	raw := example(t, "adapt/mine-branches.csv")
	old, z := prepare(t, raw, Options{})
	if old.CandidateSHA != "e047573b1964a66dd712ad5f0b2a33b55808b340b969953f591c28a1344270bd" {
		t.Fatal(old.CandidateSHA)
	}
	r, out, e := Run(example(t, "renew/mine-limited.csv"), z, Options{})
	if e != nil || out != nil || r.Status != "review" || r.Exportable || len(r.Matches) != 2 || len(r.After) != 1 {
		t.Fatal(e, r)
	}
	a, b := r.Matches[0], r.Matches[1]
	if a.From != 1 || a.To != 0 || a.Verdict != "missing" || b.From != 2 || b.To != 1 || b.Verdict != "changed" {
		t.Fatal(a, b)
	}
	if r.Before[1].ScenarioSHA != r.After[0].ScenarioSHA || r.Before[1].ReviewSHA == r.After[0].ReviewSHA {
		t.Fatal("the moved line should have the same scene but a different review")
	}
	if r.After[0].Equipment[0] != "矿用运输车" || r.Before[0].Equipment[0] != "排水泵组" {
		t.Fatal("wrong job")
	}
	for _, input := range [][]byte{example(t, "adapt/mine-fields.json"), example(t, "renew/mine-limited.csv")} {
		r, out, e := Run(input, nil, Options{})
		if e != nil || out != nil || r.Exportable || r.Status != "review" {
			t.Fatal("insufficient first batch", e, r)
		}
	}
}

func TestSameContentsDoNotCertifySource(t *testing.T) {
	raw := example(t, "adapt/mine-branches.csv")
	old, z := prepare(t, raw, Options{})
	const needle = "DO-NOT-EXPORT"
	swapped := strings.NewReplacer("SYNTHETIC-", needle+"-", "演练", needle, "值班员工", needle+"-owner", ",18,", ",22,").Replace(string(raw))
	now, out, e := Run([]byte(swapped), z, Options{})
	if e != nil || now.Status != "same" || !equal(z, out) || now.CandidateSHA != old.CandidateSHA {
		t.Fatal(e, now)
	}
	doc, _ := json.Marshal(now)
	if bytes.Contains(doc, []byte(needle)) {
		t.Fatal("private text in comparison")
	}
	for _, v := range out {
		if bytes.Contains(v, []byte(needle)) {
			t.Fatal("private text in output")
		}
	}
}

func TestEqualScenariosStillNeedBothReports(t *testing.T) {
	raw := example(t, "adapt/mine-branches.csv")
	regular := bytes.ReplaceAll(raw, []byte(",18,"), []byte(",8,"))
	none := bytes.ReplaceAll(raw, []byte(",18,"), []byte(",,"))
	_, z := prepare(t, regular, Options{Variant: 3})
	r, out, e := Run(none, z, Options{})
	if e != nil || out != nil || r.Status != "review" || r.Matches[0].Verdict != "changed" || r.Matches[1].Verdict != "same" {
		t.Fatal(e, r)
	}
	a, b := r.Before[0], r.After[0]
	if a.ScenarioSHA != b.ScenarioSHA || a.ReviewSHA == b.ReviewSHA || a.Load == b.Load || a.PerCheck != b.PerCheck || a.MaxPending != b.MaxPending {
		t.Fatal(a, b)
	}
	r, out, e = Run(none, z, Options{Variant: 4})
	if e != nil || out != nil || r.Status != "review" || r.Matches[0].Verdict != "changed" || r.Matches[1].Verdict != "variant" {
		t.Fatal(e, r)
	}
}

func TestEventQualityAndOrder(t *testing.T) {
	seq := example(t, "intake/mine-sequence.csv")
	tm := example(t, "intake/mine-time.csv")
	opts := Options{Events: true}
	old, z := prepare(t, seq, opts)
	r, out, e := Run(tm, z, opts)
	if e != nil || r.Source != "events" || r.Quality == nil || r.Quality.MissingShift || r.Quality.MissingLoad || r.Status != "same" || r.CandidateSHA != old.CandidateSHA || !equal(out, z) {
		t.Fatal(e, r)
	}
	// Six orders support one flow. Dropping two quantities leaves the
	// 2/3 threshold intact; neither synthetic file exposes the weakening.
	lines := strings.SplitN(string(seq), "\n", 2)
	more := strings.ReplaceAll(lines[1], "DEMO-", "OTHER-")
	full := []byte(string(seq) + more)
	_, six := prepare(t, full, opts)
	thin := bytes.Replace(full, []byte(",3,早班"), []byte(",,早班"), 2)
	r, out, e = Run(thin, six, opts)
	if e != nil || r.Status != "review" || r.Quality == nil || !r.Quality.MissingLoad || r.BaselineSHA != r.CandidateSHA || out != nil || r.Matches[0].Verdict != "same" {
		t.Fatal(e, r)
	}
	thin = bytes.Replace(full, []byte(",3,早班"), []byte(",3,"), 1)
	r, out, e = Run(thin, six, opts)
	if e != nil || r.Status != "review" || !r.Quality.MissingShift || out != nil {
		t.Fatal(e, r)
	}
}

func TestBaselineIntegrity(t *testing.T) {
	raw := example(t, "adapt/mine-branches.csv")
	_, z := prepare(t, raw, Options{})
	_, other := prepare(t, raw, Options{Variant: 3})
	check := func(name string, prev renewio.Files) {
		t.Helper()
		r, out, e := Run(raw, prev, Options{})
		if !errors.Is(e, ErrBaseline) || r.Status != "" || out != nil {
			t.Fatal(name, e, r)
		}
	}
	check("empty", renewio.Files{})
	check("detached", renewio.Files{"review.json": z["flow-01/review.json"], "scenario.json": z["flow-01/scenario.json"]})
	for key := range z {
		prev := maps.Clone(z)
		delete(prev, key)
		check("missing "+key, prev)
		for _, bad := range [][]byte{nil, append(bytes.Clone(z[key]), '\n'), bytes.Repeat([]byte("X"), 33<<10), other[key]} {
			prev[key] = bad
			check("changed "+key, prev)
		}
	}
	prev := maps.Clone(z)
	prev["index.json"] = bytes.Replace(z["index.json"], []byte("flow-01"), []byte("private"), 1)
	check("index", prev)
	prev = maps.Clone(z)
	prev["extra"] = []byte("hidden")
	check("extra", prev)
	prev = maps.Clone(z)
	prev["flow-02/review.json"] = other["flow-02/review.json"]
	prev["flow-02/scenario.json"] = other["flow-02/scenario.json"]
	check("mixed variants", prev)
	for _, p := range []renewio.Files{z, nil} {
		if _, out, e := Run(raw, p, Options{Expect: strings.Repeat("0", 64)}); !errors.Is(e, ErrAnchor) || out != nil {
			t.Fatal("pin", e)
		}
	}
	if _, out, e := Run(raw, nil, Options{Variant: 10000}); !errors.Is(e, adapt.ErrOption) || out != nil {
		t.Fatal("variant", e)
	}
	if _, out, e := Run(example(t, "adapt/mixed-fields.json"), z, Options{}); !errors.Is(e, adapt.ErrMixed) || out != nil {
		t.Fatal("wrong industry", e)
	}
}

func TestDuplicatedPathNeverDisambiguatedByOrder(t *testing.T) {
	raw := example(t, "adapt/mine-branches.csv")
	_, z := prepare(t, raw, Options{})
	for _, leaf := range []string{"scenario.json", "review.json"} {
		z["flow-02/"+leaf] = z["flow-01/"+leaf]
	}
	var index struct {
		Schema  string       `json:"schema"`
		Variant int          `json:"variant"`
		Flows   []adapt.Flow `json:"flows"`
	}
	if json.Unmarshal(z["index.json"], &index) != nil {
		t.Fatal("index")
	}
	index.Flows[1] = index.Flows[0]
	index.Flows[1].Directory = "flow-02"
	index.Flows[1].Index = 2
	b, _ := json.MarshalIndent(index, "", "  ")
	z["index.json"] = append(b, '\n')
	r, out, e := Run(raw, z, Options{})
	if e != nil || r.Status != "review" || out != nil || r.Matches[0].Verdict != "ambiguous" || r.Matches[1].Verdict != "ambiguous" {
		t.Fatal(e, r)
	}
}
