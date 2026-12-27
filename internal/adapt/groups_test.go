package adapt

import (
	"bytes"
	"encoding/csv"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

func TestKeepEquipmentInsideItsOwnRoute(t *testing.T) {
	raw := sample(t, "mine-branches.csv")
	if _, e := Generate(raw, Options{}); e != ErrMultiple {
		t.Fatal("single profile would merge departments", e)
	}
	all, e := AnalyzeAll(raw, "")
	if e != nil || len(all) != 2 {
		t.Fatal(e)
	}
	set, e := Assemble(all, 1)
	if e != nil || len(set.Flows) != 2 {
		t.Fatal(e)
	}
	for i, c := range []struct {
		name, own, forbidden string
		load, shifts         uint8
	}{
		{"排水泵组", "泵房", "运输|矿卡|派车", 3, 2},
		{"矿用运输车", "派车", "排水|泵房|班次三", 1, 0},
	} {
		p := all[i].values
		if !p.Partitioned || p.Omitted || p.Load != c.load || p.Shifts != c.shifts || len(set.Flows[i].Equipment) != 1 || set.Flows[i].Equipment[0] != c.name || !bytes.Contains(set.Profiles[i], []byte(c.own)) {
			t.Fatal(i, p, set.Flows[i])
		}
		for _, s := range strings.Split(c.forbidden+"|SYNTHETIC|演练员工", "|") {
			if bytes.Contains(set.Profiles[i], []byte(s)) || bytes.Contains(set.Reviews[i], []byte(s)) {
				t.Fatal("crossed workflow", s)
			}
		}
	}
	if bytes.Contains(set.Index, []byte("演练")) || bytes.Contains(set.Index, []byte("SYNTHETIC")) {
		t.Fatal("source in index")
	}
	rows, _ := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	for seed := int64(1); seed <= 30; seed++ {
		rand.New(rand.NewSource(seed)).Shuffle(len(rows)-1, func(i, j int) { rows[i+1], rows[j+1] = rows[j+1], rows[i+1] })
		var b bytes.Buffer
		if csv.NewWriter(&b).WriteAll(rows) != nil {
			t.Fatal("csv")
		}
		a, e := AnalyzeAll(b.Bytes(), "auto")
		if e != nil || !reflect.DeepEqual(a, all) {
			t.Fatalf("input order dependence at %d: %v", seed, e)
		}
	}
}

func TestOutlierCasesCannotSupplyOtherFlowFields(t *testing.T) {
	rows, _ := csv.NewReader(bytes.NewReader(sample(t, "mine-branches.csv"))).ReadAll()
	for i := 1; i < len(rows); i++ {
		x := rows[i]
		if x[3] == "矿用自卸车" {
			// Exactly two complete transport cases remain. The third still
			// votes for vehicle if equipment is mistakenly pooled globally.
			if x[2] == "SYNTHETIC-8" {
				x[4] = "unrecognized"
			}
		}
	}
	var b bytes.Buffer
	if e := csv.NewWriter(&b).WriteAll(rows); e != nil {
		t.Fatal(e)
	}
	set, e := AnalyzeAll(b.Bytes(), "auto")
	if e != nil || len(set) != 1 || !set[0].values.Omitted || set[0].values.Partitioned {
		t.Fatal(e, set)
	}
	if x := set[0].Choice(1); len(x.Equipment) != 1 || x.Equipment[0] != "排水泵组" {
		t.Fatal(x)
	}
}

func TestKnownContradictionAndAmbiguity(t *testing.T) {
	raw := sample(t, "mine-drainage.csv")
	wrong := bytes.ReplaceAll(raw, []byte("井下排水泵"), []byte("矿用自卸车"))
	wrong = bytes.ReplaceAll(wrong, []byte("主排水泵"), []byte("矿用自卸车"))
	if _, e := AnalyzeAll(wrong, "mining"); e != ErrConflict {
		t.Fatal("a vehicle was attached to the pump room", e)
	}
	var noisy strings.Builder
	noisy.Write(sample(t, "mine-branches.csv"))
	for i := 0; i < 6; i++ {
		noisy.WriteString("x,y,unknown" + string(rune('a'+i)) + ",,,1,2,,\n")
	}
	if _, e := AnalyzeAll([]byte(noisy.String()), "auto"); e != ErrFragmented {
		t.Fatal("insufficient coverage across multiple flows", e)
	}
	one, e := Analyze(sample(t, "warehouse.csv"), "")
	if e != nil {
		t.Fatal(e)
	}
	two, e := Analyze(raw, "")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Assemble([]Template{one, two}, 1); e != ErrMixed {
		t.Fatal(e)
	}
	if _, e = Assemble(nil, 1); e != ErrScope {
		t.Fatal(e)
	}
	if _, e = Assemble(make([]Template, MaxFlows+1), 1); e != ErrScope {
		t.Fatal(e)
	}
}

func BenchmarkMultiFlow(b *testing.B) {
	raw := sample(b, "mine-branches.csv")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		all, e := AnalyzeAll(raw, "")
		if e != nil {
			b.Fatal(e)
		}
		if _, e = Assemble(all, 1); e != nil {
			b.Fatal(e)
		}
	}
}
