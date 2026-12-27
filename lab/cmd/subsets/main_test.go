package main

import (
	"bytes"
	"encoding/csv"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Derive membership again from the emitted table, not from the code that
// generated its mask. Every chosen order must keep every input row in order.
func TestExhaustiveWholeOrders(t *testing.T) {
	for _, d := range experiments {
		s, err := load(filepath.Join("..", "..", "..", "examples", "adapt"), d)
		if err != nil {
			t.Fatal(err)
		}
		whole := map[string][][]string{}
		for _, r := range s.records[1:] {
			whole[r[2]] = append(whole[r[2]], r)
		}
		seen := map[string]bool{}
		var sizes [10]int
		for mask := 1; mask <= all; mask++ {
			rows, err := csv.NewReader(bytes.NewReader(s.subset(mask))).ReadAll()
			if err != nil || !slices.Equal(s.records[0], rows[0]) {
				t.Fatal("invalid header", err)
			}
			sub := map[string][][]string{}
			for _, row := range rows[1:] {
				sub[row[2]] = append(sub[row[2]], row)
			}
			pumps := 0
			var ids []string
			for id, events := range sub {
				if !reflect.DeepEqual(whole[id], events) {
					t.Fatal("partial ticket")
				}
				ids = append(ids, id)
				if strings.Contains(events[0][3], "泵") {
					pumps++
				}
			}
			slices.Sort(ids)
			key := strings.Join(ids, ",")
			if len(ids) == 0 || seen[key] {
				t.Fatal("duplicate or empty subset")
			}
			seen[key] = true
			sizes[len(ids)]++
			p, q := d.equipment(s.support(mask))
			if pumps != p || len(ids)-pumps != q {
				t.Fatal("wrong object composition")
			}
		}
		if len(seen) != 511 || sizes != [10]int{0, 9, 36, 84, 126, 126, 84, 36, 9, 1} {
			t.Fatal(sizes)
		}
	}
}

func TestIndependentCompositionCounts(t *testing.T) {
	for _, d := range experiments {
		var both, reuse [10]int
		count := map[string]int{}
		for a := 0; a <= 6; a++ {
			for b := 0; b <= 3; b++ {
				c := counts{a, b}
				if c.n() == 0 {
					continue
				}
				count[d.prediction(c)] += c.combinations()
				if c.both() {
					both[c.n()] += c.combinations()
				}
				if d.mayReuse(c) {
					reuse[c.n()] += c.combinations()
				}
			}
		}
		wanted := [10]int{6: 20, 7: 15, 8: 6, 9: 1}
		if both != wanted || count[two] != 42 {
			t.Fatal(both, count)
		}
		if d.majorPump {
			if reuse != [10]int{9: 1} || count[one] != 241 || count[fallback] != 228 {
				t.Fatal(reuse, count)
			}
		} else if reuse != wanted || count[one] != 316 || count[generic] != 108 || count[fallback] != 45 {
			t.Fatal(reuse, count)
		}
	}
}

func TestClassificationDoesNotTrustPositionOrStatus(t *testing.T) {
	d := experiments[1]
	line := flow{Industry: "矿业", Assets: "至少三张不同工单支持的类别", Process: "多张工单一致的环节顺序", Equipment: []string{"排水泵组"}, Stages: []string{"班次交接", "设备巡检", "交接归档"}, Load: "较多附件", Shifts: "通用交接"}
	second := line
	second.Equipment = []string{"矿用运输车"}
	second.Load = "少量附件"
	ok := true
	base := invocation{report: report{Status: "same", Exportable: &ok, Batch: "base", After: []flow{line, second}}, zip: []byte("same")}
	if got := d.assess(counts{5, 3}, base, base); got.falsePass || len(got.problems) > 0 {
		t.Fatal(got)
	}
	if got := d.assess(counts{6, 2}, base, base); !got.falsePass || len(got.problems) == 0 {
		t.Fatal("accepted an unsupported line")
	}
	changed := base
	changed.After = []flow{second, second}
	if got := d.assess(counts{5, 3}, base, changed); !got.falsePass || got.paths == 2 {
		t.Fatal("duplicate line mistaken for both businesses")
	}
	changed.After = []flow{line, second}
	changed.zip = []byte("changed")
	if got := d.assess(counts{5, 3}, base, changed); !got.falsePass || got.released {
		t.Fatal("changed archive accepted")
	}
}
