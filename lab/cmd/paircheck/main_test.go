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

func TestPhysicalOmissions(t *testing.T) {
	var projections [2]map[mask][]string
	for f := range projections {
		src, err := load(filepath.Join("..", "..", ".."), f == 1)
		if err != nil {
			t.Fatal(err)
		}
		projections[f] = map[mask][]string{}
		h := src.rows[0]
		id, part := slices.Index(h, "工单号"), slices.Index(h, "工单分区")
		identifier := func(row []string) string {
			if part < 0 {
				return row[id]
			}
			return row[part] + "/" + row[id]
		}
		var original []string
		for _, row := range src.rows[1:] {
			if !slices.Contains(original, identifier(row)) {
				original = append(original, identifier(row))
			}
		}
		if len(original) != orders {
			t.Fatal("wrong order count")
		}
		for _, m := range combinations() {
			rows, e := csv.NewReader(bytes.NewReader(src.omit(m))).ReadAll()
			if e != nil {
				t.Fatal(e)
			}
			// Independently rebuild by the original first-seen composite keys
			// in these particular files. No labels from the writer are used.
			want := [][]string{h}
			for _, entry := range src.rows[1:] {
				key := slices.Index(original, identifier(entry))
				if !m.has(key) {
					want = append(want, entry)
				}
			}
			if !reflect.DeepEqual(rows, want) {
				t.Fatal(m.labels(), "surviving cells or partition scope changed")
			}
			for _, entry := range rows[1:] {
				var cells []string
				for _, k := range []string{"行业", "设备类型", "环节", "事件序号", "附件数", "班次"} {
					cells = append(cells, entry[slices.Index(h, k)])
				}
				projections[f][m] = append(projections[f][m], strings.Join(cells, "/"))
			}
		}
		// The partitioned table deliberately reuses four numbers. Losing
		// the scope would join distinct equipment and shift histories.
		if part >= 0 {
			for _, r := range src.rows[1:] {
				r[part] = "single"
			}
			if _, e := classify(src.rows, true); e == nil {
				t.Fatal("collapsed key scope was accepted")
			}
		}
	}
	if !reflect.DeepEqual(projections[0], projections[1]) {
		t.Fatal("retained business events do not match")
	}
}

func TestMasksAndPredictions(t *testing.T) {
	names := map[string]bool{}
	types := map[string]int{}
	observed := []row{}
	for _, m := range combinations() {
		name := m.labels()
		if names[name] || m.size() > 2 {
			t.Fatal(name)
		}
		names[name] = true
		state, hints := m.next()
		change := m.present()
		status := "same"
		if change != intact {
			status = "review"
		}
		observed = append(observed, row{drop: m, state: state, risk: hints, status: status, batch: change.String(), now: change})
		types[state+"/"+change.String()+"/"+hints.String()]++
	}
	want := map[string]int{
		"stable/same/same":                   1,
		"changed/same/shifts":                8 + 16,
		"changed/same/paths+evidence":        4,
		"changed/same/paths+shifts+evidence": 32,
		"deferred/shifts/same":               12,
		"deferred/paths+evidence/same":       6,
	}
	if !reflect.DeepEqual(types, want) || len(names) != 79 {
		t.Fatal(types, len(names))
	}
	if err := link(observed); err != nil {
		t.Fatal(err)
	}
	for _, r := range observed {
		if r.drop.size() == 1 && (r.tried != 11 || r.different != 3) {
			t.Fatal("expected three problematic next omissions")
		}
		if r.drop.size() == 2 && (r.tried != 0 || r.different != 0) {
			t.Fatal("no physical triplets in this experiment")
		}
	}
	observed[1].risk = route
	if err := link(observed); err == nil {
		t.Fatal("wrong single-omission warning went unnoticed")
	}
}

func TestOnlyRemoveTopLevelMetadata(t *testing.T) {
	const control = `{"x":0, "nested":{"minimization":false}}`
	const annotation = `"minimization":{"people":true,"contact":true,"notes":true,"local_keys":true}`
	paired := strings.Replace(control, `"x":0`, `"x":0, `+annotation, 1)
	got, err := publicBytes([]byte(paired), true)
	if err != nil || string(got) != control {
		t.Fatal("rest of report should remain byte-identical")
	}
	if _, err := publicBytes([]byte(control), false); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{control, strings.Replace(paired, "true", "false", 1), strings.Replace(paired, annotation, annotation+","+annotation, 1), strings.Replace(paired, `"people":true`, `"people":true,"extra":true`, 1)} {
		if _, err := publicBytes([]byte(bad), true); err == nil {
			t.Fatal("invalid annotation")
		}
	}
}

func TestSensitivityBits(t *testing.T) {
	const block = `{"state":"changed","paths":true,"shifts":false,"order":false,"load":false,"evidence":true,"insufficient":false}`
	state, risk, err := checkSensitivity([]byte(block))
	if err != nil || state != "changed" || risk != route {
		t.Fatal("expected transport coverage and evidence warnings")
	}
	for _, bad := range []string{strings.Replace(block, `"paths":true`, `"paths":false`, 1), strings.Replace(block, `"order":false`, `"order":true`, 1), strings.Replace(block, `"load":false,`, "", 1)} {
		if _, _, err := checkSensitivity([]byte(bad)); err == nil {
			t.Fatal("inconsistent flags")
		}
	}
}
