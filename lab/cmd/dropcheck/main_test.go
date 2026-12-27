package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Re-read the physically generated CSV independently of the writer. A
// partitioned repeated reference must remove one order and keep the others.
func TestLeaveOneOrderOut(t *testing.T) {
	seen := map[string]bool{}
	total := 0
	rows := design()
	for _, spec := range rows {
		if seen[spec.id] || spec.base != "" && !seen[spec.base] {
			t.Fatal("invalid case graph", spec.id)
		}
		seen[spec.id] = true
		if spec.equal < 0 {
			continue
		}
		src := spec.generate()
		full, e := csv.NewReader(bytes.NewReader(src.csvWithout(-1))).ReadAll()
		if e != nil {
			t.Fatal(spec.id, e)
		}
		if len(src.orders) != len(spec.items) {
			t.Fatal(spec.id, "wrong full denominator")
		}
		if spec.style.mapped && (!json.Valid(src.book) || !containsInput(src.book)) {
			t.Fatal(spec.id, "missing private codebook")
		}
		if !containsInput(src.csvWithout(-1)) {
			t.Fatal(spec.id, "unmarked control")
		}
		id := func(r []string) string {
			if spec.style.partitioned {
				return r[1] + "/" + r[7]
			}
			return r[1]
		}
		set := map[string]bool{}
		for i := range src.orders {
			total++
			less, e := csv.NewReader(bytes.NewReader(src.csvWithout(i))).ReadAll()
			if e != nil {
				t.Fatal(spec.id, e)
			}
			keep := map[string]bool{}
			for _, r := range less[1:] {
				keep[id(r)] = true
			}
			if len(keep) != len(spec.items)-1 {
				t.Fatal(spec.id, "removed wrong number of orders")
			}
			ref := [][]string{full[0]}
			for _, r := range full[1:] {
				if keep[id(r)] {
					ref = append(ref, r)
				} else {
					set[id(r)] = true
				}
			}
			if !reflect.DeepEqual(less, ref) {
				t.Fatal(spec.id, "changed surviving rows or left a partial order")
			}
		}
		if len(set) != len(spec.items) {
			t.Fatal(spec.id, "duplicate leave-one-out control")
		}
	}
	if len(rows) != 22 || total != 151 || total+2*len(rows) != 195 {
		t.Fatal("unexpected experiment size", len(rows), total)
	}
}

func TestBoundaryUsesShapeNotOrderCount(t *testing.T) {
	for _, count := range []int{32, 33} {
		x := trial{items: boundary(count)}
		s := x.generate()
		if len(s.orders) != 33 || x.structures() != count {
			t.Fatal("order and structure counts conflated")
		}
		// The 32-class example contains two different source spellings.
		if x.items[32].alias != (count == 32) {
			t.Fatal("missing normalization control")
		}
	}
	for _, tt := range []struct {
		groups, code int
		expected     string
	}{
		{32, 0, "stable"}, {33, 0, "limited"}, {32, 3, "deferred"}, {33, 3, "deferred"},
	} {
		got, mask := (reference{equal: 33, impact: load}).answer(result{code: tt.code}, tt.groups)
		if got != tt.expected || mask != 0 {
			t.Fatal(tt.expected, got, mask)
		}
	}
}

func TestSummaryIsAggregateOnly(t *testing.T) {
	const base = `{"state":"changed","paths":false,"shifts":true,"load":false,"order":false,"evidence":false,"insufficient":false}`
	state, mask, e := summary([]byte(base))
	if e != nil || state != "changed" || mask != shifts {
		t.Fatal("valid state", e)
	}
	for _, bad := range []string{
		strings.Replace(base, `"paths":false,`, "", 1),
		strings.Replace(base, `"order":false`, `"order":null`, 1),
		strings.Replace(base, "changed", "not-assessed", 1),
		strings.Replace(base, "}", `,"ticket":"DX-ID-000"}`, 1),
	} {
		if _, _, e := summary([]byte(bad)); e == nil {
			t.Fatal("invalid sensitivity schema accepted")
		}
	}
}

func TestBusinessDeltaFromFiles(t *testing.T) {
	target := flow{Index: 1, Industry: "矿业", Equipment: []string{"排水泵组"}, Stages: []string{"班次交接", "设备巡检", "交接归档"}, Load: "常规附件", Shifts: "两班交接", Rate: 2, Max: 8}
	makeResult := func(f flow) result { return result{report: report{facts: facts{After: []flow{f}}}} }
	for _, tt := range []struct {
		change func(*flow)
		want   flags
	}{
		{func(f *flow) { f.Index = 2 }, order},
		{func(f *flow) { f.Load = "标准档" }, load},
		{func(f *flow) { f.Rate = 1 }, load},
		{func(f *flow) { f.Max = 4 }, load},
		{func(f *flow) { f.Shifts = "通用交接" }, shifts},
		{func(f *flow) { f.Basis = "行业列明确指定" }, evidence},
		{func(f *flow) { f.Equipment = []string{"矿用运输车"}; f.Shifts = "另班" }, paths},
		{func(f *flow) { f.Process = "行业基础流程" }, paths | evidence | insufficient},
		{func(f *flow) { f.Assets = "行业通用对象" }, paths | evidence | insufficient},
	} {
		next := target
		tt.change(&next)
		if got := differences(makeResult(target), makeResult(next)); got != tt.want {
			t.Fatal(tt.want, got)
		}
	}
	full, other := makeResult(target), makeResult(target)
	full.bundle = []byte("baseline")
	other.bundle = slices.Clone(full.bundle)
	other.bundle[0] = 'x'
	var ref reference
	if ref.add(full, other) == nil {
		t.Fatal("unequal ZIP accepted as identical")
	}
}
