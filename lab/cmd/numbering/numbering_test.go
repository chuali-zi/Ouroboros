package main

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func decode(t *testing.T, b []byte) [][]string {
	t.Helper()
	rows, e := csv.NewReader(bytes.NewReader(b)).ReadAll()
	if e != nil || len(rows) < 2 {
		t.Fatal("invalid CSV", e)
	}
	return rows[1:]
}

func TestDesignAndStoredRows(t *testing.T) {
	data, e := os.ReadFile("../../results/numbering.csv")
	if e != nil {
		t.Fatal(e)
	}
	rows, all := decode(t, data), grid()
	if len(rows) != 360 || len(all) != len(rows) {
		t.Fatal("matrix size", len(rows), len(all))
	}
	seen := map[string]bool{}
	controls := map[string]bool{}
	counts := map[string]int{}
	for i, x := range all {
		id := fmt.Sprint(i + 1)
		local, e := sample(id, "local")
		if e != nil {
			t.Fatal(e)
		}
		part, unique := x.input("part"), x.input("unique")
		a, b, c := decode(t, local), decode(t, part), decode(t, unique)
		if len(a) != 6*x.n || len(a) != len(b) || len(a) != len(c) {
			t.Fatal("changed row count", id)
		}
		pooled := map[string]bool{}
		scoped := map[[2]string]bool{}
		qualified := map[string]bool{}
		for j, source := range a {
			if !slices.Equal(source, b[j][:8]) {
				t.Fatal("changed more than partition", id, j)
			}
			pooled[source[2]] = true
			scoped[[2]string{b[j][8], b[j][2]}] = true
			qualified[c[j][2]] = true
		}
		if len(pooled) != 2*x.n-x.reused || len(scoped) != 2*x.n || len(qualified) != len(scoped) {
			t.Fatal("different number of orders", id)
		}
		r := rows[i]
		key := sum(local)
		if seen[key] || r[0] != id || r[1] != x.kind || r[7] != siteStop || r[12] != "true" || r[13] != key {
			t.Fatal("duplicate condition or stored result drift", id)
		}
		seen[key] = true
		controls[sum(unique)] = true
		counts[x.kind]++
	}
	if len(controls) != 60 || counts[gaps] != 72 || counts[same] != 72 || counts[mixed] != 216 {
		t.Fatal(len(controls), counts)
	}
}

func TestTwinInputs(t *testing.T) {
	a, b := twins(false, "hidden"), twins(true, "hidden")
	if !bytes.Equal(a, b) || len(decode(t, a)) != 18 || sum(a) != "f0aa544317a4f21564bdd9b3da0b3648b37ddb243e0cdbfefae8c2ce74090106" {
		t.Fatal("the ambiguous input has changed")
	}
	for _, m := range []string{"local", "part"} {
		if bytes.Equal(twins(false, m), twins(true, m)) {
			t.Fatal("removed distinguishing information", m)
		}
	}
	for _, id := range []string{"0", "361", "user.csv"} {
		if _, e := sample(id, "local"); e == nil {
			t.Fatal("invalid id accepted", id)
		}
	}
}

func TestFailureIsNotARefusal(t *testing.T) {
	for _, s := range []string{"", "unknown failure", "同一工单编号下的站点信息不一致 FT-PRIVATE"} {
		if _, e := inspect(nil, []byte(s), nil); e == nil {
			t.Fatal("invalid failure accepted", s)
		}
	}
	if x, e := inspect(nil, []byte("出现多个行业的证据"), nil); e != nil || x.stop != sectorStop {
		t.Fatal(e)
	}
	x := row{trial: trial{kind: mixed}, local: siteStop, part: sectorStop, identical: true}
	if !x.ok() {
		t.Fatal("lost valid refusal")
	}
	x.part = groupStop
	if x.ok() {
		t.Fatal("wrong reason accepted")
	}
}

func TestUnobservedPathIsDetected(t *testing.T) {
	probe := trial{kind: gaps}
	a := sectors[0]
	ref := result{flows: []view{a.expected(1, 0, small), a.expected(2, 0, small)}, signature: "ref"}
	if !probe.reference(ref) {
		t.Fatal("control rejected")
	}
	wrong := a.expected(1, 0, small)
	wrong.steps = strings.Join(a.stage[:], " ")
	obs := result{flows: []view{wrong}, signature: "observed"}
	if probe.reference(obs) || classify(probe, obs, ref) != phantom {
		t.Fatal("missed invented route")
	}
	obs.flows[0].learned = false
	if classify(probe, obs, ref) != fallback {
		t.Fatal("confused fallback with learned route")
	}
	obs.flows[0] = a.expected(1, 0, small)
	if classify(trial{kind: same}, obs, ref) != pooled || classify(trial{kind: mixed}, obs, ref) != cross {
		t.Fatal("misclassified merged or mixed sample")
	}
}
