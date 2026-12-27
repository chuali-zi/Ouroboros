package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func table(t *testing.T, raw []byte) [][]string {
	t.Helper()
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil || len(rows) == 0 {
		t.Fatal("invalid CSV", err)
	}
	return rows[1:]
}

func TestDesignAndStoredMeasurements(t *testing.T) {
	raw, e := os.ReadFile("../../results/fitguards.csv")
	if e != nil {
		t.Fatal(e)
	}
	md, e := os.ReadFile("../../results/fitguards.md")
	if e != nil || !bytes.Contains(md, []byte(digest(raw))) {
		t.Fatal("missing CSV digest")
	}
	got, all := table(t, raw), design()
	if len(got) != 40 || len(all) != len(got) {
		t.Fatal("changed test population")
	}
	hashes := map[string]string{}
	seen := map[string]bool{}
	for i, x := range all {
		row := got[i]
		sum := digest(x.input)
		if _, exists := hashes[x.id]; exists || seen[sum] {
			t.Fatal("duplicate case", x.id)
		}
		seen[sum] = true
		if len(row) != 11 || row[0] != x.id || row[4] != sum || row[5] != x.want || row[6] != x.want || row[7] != x.notice || row[8] != x.notice || row[10] != "符合" {
			t.Fatal("stored label mismatch", x.id)
		}
		size := 64
		if strings.HasPrefix(x.want, "拒绝·") {
			size = 0
		} else if x.want == split {
			size = 129
		}
		if len(row[9]) != size {
			t.Fatal("unexpected scenario count", x.id)
		}
		hashes[x.id] = row[9]
	}
	for _, group := range [][]string{
		{"id-separate", "id-unique", "field-two", "field-en", "field-three"},
		{"id-alias", "id-uniform"},
		{"split-clean", "split-empty", "split-alias"},
		{"load-majority", "load-mirror", "load-duplicate", "load-three", "load-min", "load-share", "split-car"},
		{"sector-mine", "missing-enough", "missing-near"},
	} {
		first := hashes[group[0]]
		for _, id := range group {
			if first == "" || hashes[id] != first {
				t.Fatal("expected byte-identical scenarios", id)
			}
		}
	}
}

// Count complete synthetic tickets directly from declarations of which
// identifiers are synonyms. Compare against ignoring both kind and scope.
func TestNumberingWitness(t *testing.T) {
	for mode, want := range map[string][2]int{
		"cross": {3, 0}, "same": {3, 0}, "one": {1, 0}, "generic": {3, 0},
		"unique": {0, 0}, "separate": {3, 0}, "aliases": {3, 3}, "uniform": {3, 3},
	} {
		var rows []map[string]any
		if e := json.Unmarshal(warehouse(mode), &rows); e != nil || len(rows) != 9 {
			t.Fatal(mode, e)
		}
		byKey := [2]map[string]int{{}, {}}
		for _, r := range rows {
			for _, key := range []string{"工单号", "工单编号", "work order id", "入库单号", "出库单号"} {
				value, ok := r[key]
				if !ok {
					continue
				}
				family := "工单"
				if key == "入库单号" || key == "出库单号" {
					family = key
				}
				bit := 1 << (int(r["序号"].(float64)) - 1)
				byKey[0][fmt.Sprint(value)] |= bit
				byKey[1][fmt.Sprint(r["工单分区"], "/", family, "/", value)] |= bit
			}
		}
		got := [2]int{}
		for i, g := range byKey {
			for _, order := range g {
				if order == 7 {
					got[i]++
				}
			}
		}
		if got != want {
			t.Fatal(mode, got, want)
		}
	}
}

func TestIndependentVotingDenominators(t *testing.T) {
	// All light, all tickets, pump light, pump tickets.
	want := map[string][4]int{
		"load-majority": {3, 11, 3, 3}, "load-mirror": {8, 11, 0, 3},
		"load-three": {3, 5, 3, 3}, "load-duplicate": {3, 5, 3, 3}, "load-four": {4, 6, 4, 4},
		"load-min": {3, 4, 2, 3}, "load-share": {5, 7, 3, 5}, "load-both": {6, 8, 4, 6},
	}
	for _, x := range design() {
		expected, ok := want[x.id]
		if !ok {
			continue
		}
		tickets := map[string][2]string{}
		for _, r := range table(t, x.input) {
			item := [2]string{r[3], r[6]}
			if old, ok := tickets[r[2]]; ok && old != item {
				t.Fatal("inconsistent ticket", x.id)
			}
			tickets[r[2]] = item
		}
		values := [4]int{}
		for _, item := range tickets {
			values[1]++
			if item[1] == "1" {
				values[0]++
			}
			if item[0] == "排水泵" {
				values[3]++
				if item[1] == "1" {
					values[2]++
				}
			}
		}
		if values != expected {
			t.Fatal(x.id, values, expected)
		}
		delete(want, x.id)
	}
	if len(want) != 0 {
		t.Fatal("missing cases", want)
	}
}

func TestReviewMustAgreeWithBody(t *testing.T) {
	p := profile{Version: "fit-mining-v1", Lines: strings.Split(pumpLines, "|")}
	for _, step := range strings.Split(inspection, "|") {
		p.Stages = append(p.Stages, struct{ Title string }{step})
	}
	p.Inventory.Max, p.Inventory.Per = 4, 1
	r := review{Code: "mining", Industry: "矿业", Load: "少量附件", Assets: "至少三张不同工单支持的类别", Process: "多张工单一致的环节顺序", ID: "x"}
	f := &flow{Equipment: []string{"排水泵组"}, Steps: strings.Split(inspection, "|"), ID: "x"}
	kind, note, e := assess(r, p, f)
	if e != nil || kind != pumpLight || note != "" {
		t.Fatal(kind, note, e)
	}
	f.ID = "y"
	if _, _, e = assess(r, p, f); e == nil {
		t.Fatal("manifest mismatch accepted")
	}
	p.Inventory.Per = 2
	if _, _, e = assess(r, p, nil); e == nil {
		t.Fatal("inconsistent load accepted")
	}
	if classify("程序异常") != "" {
		t.Fatal("unexpected failure treated as a business rejection")
	}
}
