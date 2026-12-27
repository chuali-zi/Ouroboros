package adapt

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// Include aliases of the first and final events too. Generic names such as
// 入库 and 归档 occur in several catalogs, so test the full ordered triple.
func TestWorkflowAliasMatrix(t *testing.T) {
	variants := func(s stage) []string { return strings.Split(s.label+"|"+s.aliases, "|") }
	matched, rejected := 0, 0
	for d, source := range library {
		last := len(source.steps) - 1
		for j := 1; j < last; j++ {
			for _, first := range variants(source.steps[0]) {
				for _, middle := range variants(source.steps[j]) {
					for _, end := range variants(source.steps[last]) {
						path := [3]string{first, middle, end}
						var b bytes.Buffer
						b.WriteString("case_id,step,stage\n")
						for i := 0; i < 3; i++ {
							for k, name := range path {
								fmt.Fprintf(&b, "%d,%d,%s\n", i, k+1, name)
							}
						}
						for x, target := range library {
							all, err := AnalyzeAll(b.Bytes(), target.code)
							if x == d {
								want := route{1, uint8(j + 1), uint8(last + 1)}
								if err != nil || len(all) != 1 || all[0].values.Stages != want {
									t.Fatalf("lost %s workflow %q: %v", source.code, path, err)
								}
								matched++
							} else {
								if err != ErrMixed || len(all) != 0 {
									t.Fatalf("combined %s workflow %q with %s: %v", source.code, path, target.code, err)
								}
								rejected++
							}
						}
					}
				}
			}
		}
	}
	t.Logf("matched %d complete workflows, rejected %d conflicting choices", matched, rejected)
}

// Keep the same evidence for each branch, changing the sample format,
// private columns, identities, exact quantities, row order and duplicate
// rows. The index, every profile and every review must stay byte-identical.
func TestPrivateValuesInWorkflowCollection(t *testing.T) {
	raw := sample(t, "mine-branches.csv")
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	collect := func(data []byte) Collection {
		t.Helper()
		templates, err := AnalyzeAll(data, "auto")
		if err != nil {
			t.Fatal(err)
		}
		clear(data)
		c, err := Assemble(templates, 1)
		if err != nil || len(c.Profiles) != 2 || len(c.Reviews) != 2 {
			t.Fatalf("incomplete workflow collection: %v", err)
		}
		return c
	}
	want := collect(raw)
	rng := rand.New(rand.NewSource(827))
	for trial := 0; trial < 100; trial++ {
		var changed []map[string]any
		for _, cols := range rows[1:] {
			step, err := strconv.Atoi(cols[5])
			if err != nil {
				t.Fatal(err)
			}
			count, err := strconv.Atoi(cols[6])
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case count <= 4:
				count = rng.Intn(5)
			case count <= 12:
				count = 5 + rng.Intn(8)
			default:
				count = 13 + rng.Intn(999988)
			}
			row := map[string]any{
				"工作面": fmt.Sprintf("PRIVATE MINE-%d", trial), "矿区": "演练场地",
				"CASE-ID": fmt.Sprintf("PRIVATE 工单 %d %s", trial, cols[2]), "equipment": cols[3],
				"stage": cols[4], "step_no": step * 42, "attachment_count": count, "shift": cols[7],
				fmt.Sprintf("PRIVATE-column-%d", rng.Int()): "example@example.invalid",
				"备注": "医院，科室，车间，拣货，仓位, \n" + strings.Repeat("DEMO-PRIVATE ", rng.Intn(90)),
			}
			changed = append(changed, row)
			if rng.Intn(3) == 0 {
				changed = append(changed, row)
			}
		}
		rng.Shuffle(len(changed), func(i, j int) { changed[i], changed[j] = changed[j], changed[i] })
		data, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		if got := collect(data); !reflect.DeepEqual(got, want) {
			t.Fatalf("private substitution changed the collection at trial %d", trial)
		}
	}
}
