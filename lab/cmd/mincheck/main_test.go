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

func readCSV(t *testing.T, raw []byte) [][]string {
	t.Helper()
	rows, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(raw, []byte("\ufeff")))).ReadAll()
	if err != nil {
		t.Fatal("invalid synthetic CSV in a legal pair", err)
	}
	return rows
}

// Independently select the clean header's columns in the full input. Do not
// call the product or use the minimization list as the projection criterion.
func TestManualProjection(t *testing.T) {
	seen := map[string]bool{}
	counts := map[byte]int{}
	var matched, written int
	names := map[string]marks{}
	for _, tc := range design() {
		if seen[tc.id] || tc.form.base != "" && !seen[tc.form.base] {
			t.Fatal(tc.id, "invalid control graph")
		}
		seen[tc.id] = true
		counts[tc.id[0]]++
		if !tc.paired() {
			continue
		}
		matched++
		if tc.status != "review" {
			written++
		}
		ref, raw := tc.build()
		if !marked(raw.csv) || !bytes.Equal(ref.mapping, raw.mapping) {
			t.Fatal(tc.id, "expected marked input with an invariant codebook")
		}
		original, full := readCSV(t, ref.csv), readCSV(t, raw.csv)
		if len(original) != len(full) || len(original[0])+len(tc.extra) != len(full[0]) {
			t.Fatal(tc.id, "wrong dimensions")
		}
		for j, name := range original[0] {
			k := slices.Index(full[0], name)
			if k == -1 {
				t.Fatal(tc.id, "missing business field")
			}
			for i := range full {
				if original[i][j] != full[i][k] {
					t.Fatal(tc.id, "business value changed")
				}
			}
		}
		if tc.id[0] == 'A' {
			if len(tc.extra) != 1 || names[tc.extra[0]] != 0 || !bytes.Contains(raw.csv, []byte("\"\"MX-QUOTE\"\"\nMX-NEXT")) {
				t.Fatal(tc.id, "missing a unique single-column control or CSV quoting")
			}
			names[tc.extra[0]] = tc.want
		}
		if tc.form.partition && tc.form.kind == "dual" {
			parts := map[string]bool{}
			for _, row := range original[1:] {
				if row[3] == original[1][3] {
					parts[row[7]] = true
				}
			}
			if len(parts) != 2 {
				t.Fatal(tc.id, "missing repeated number across different partitions")
			}
		}
	}
	want := map[byte]int{'A': 19, 'B': 14, 'C': 23, 'D': 15, 'E': 49}
	if !reflect.DeepEqual(counts, want) || matched != 33 || written != 30 || len(names) != 19 {
		t.Fatal("unexpected matrix", counts, matched, written)
	}
}

func TestReservedRolesOnlyRenameOneColumn(t *testing.T) {
	reserved := map[string]bool{}
	for _, tc := range design() {
		if tc.role == "" {
			continue
		}
		if reserved[tc.reserved] {
			t.Fatal("duplicate reserved name", tc.id)
		}
		reserved[tc.reserved] = true
		clean, raw := tc.build()
		var before, after codebook
		if json.Unmarshal(clean.mapping, &before) != nil || json.Unmarshal(raw.mapping, &after) != nil {
			t.Fatal(tc.id, "invalid local map")
		}
		a, b := readCSV(t, clean.csv), readCSV(t, raw.csv)
		j := slices.Index(a[0], before.Columns[tc.role])
		if j < 0 || b[0][j] != tc.reserved || after.Columns[tc.role] != tc.reserved {
			t.Fatal(tc.id, "header and map must have matching names")
		}
		b[0][j], after.Columns[tc.role] = a[0][j], before.Columns[tc.role]
		if !reflect.DeepEqual(a, b) || !reflect.DeepEqual(before, after) {
			t.Fatal(tc.id, "unexpected input variation")
		}
	}
	for _, h := range labels() {
		if !reserved[h] {
			t.Fatal("missing reserved role control")
		}
	}
}

func TestBoundaryFixtures(t *testing.T) {
	for _, tc := range design() {
		if tc.form.kind != "rows" && !slices.Contains([]string{"file", "file+", "cell", "cell+"}, tc.fault) {
			continue
		}
		_, raw := tc.build()
		items := readCSV(t, raw.csv)
		longest := 0
		for _, row := range items {
			for _, value := range row {
				longest = max(longest, len(value))
			}
		}
		wantCell, wantFile, wantRows := 16<<10, 1<<20, 4096
		switch tc.fault {
		case "cell+":
			wantCell++
		case "file+":
			wantFile++
		case "rows+":
			wantRows++
		}
		if longest > wantCell || len(raw.csv) > wantFile || len(items)-1 > wantRows {
			t.Fatal(tc.id, "unexpected independent limit")
		}
		if longest != wantCell && len(raw.csv) != wantFile && len(items)-1 != wantRows {
			t.Fatal(tc.id, "boundary not exercised")
		}
	}
}

func TestAnnotationAndExactPublicBytes(t *testing.T) {
	const info = `{"people":false,"contact":true,"notes":true,"local_keys":true}`
	for _, input := range []string{
		`{"minimization":` + info + `, "x":1, "y":{"minimization":true}}`,
		`{ "x":1, "minimization":` + info + `, "y":{"minimization":true}}`,
		`{ "x":1, "y":{"minimization":true}, "minimization":` + info + `}`,
	} {
		pub, raw, err := splitReport([]byte(input))
		if err != nil || string(pub) != `{ "x":1, "y":{"minimization":true}}` || string(raw) != info {
			t.Fatal("public report bytes changed", string(pub), err)
		}
		mask, err := parseInfo(raw)
		if err != nil || mask != contact|notes {
			t.Fatal("wrong mask", mask, err)
		}
	}
	for _, bad := range []string{
		strings.Replace(info, "false", "null", 1),
		strings.Replace(info, `"local_keys":true`, `"local_keys":false`, 1),
		strings.Replace(info, `"notes":true,`, "", 1),
		strings.Replace(info, "}", `,"extra":"value"}`, 1),
		strings.Replace(info, "}", `,"people":false}`, 1),
	} {
		if _, err := parseInfo([]byte(bad)); err == nil {
			t.Fatal("ambiguous annotation accepted")
		}
	}
	if _, _, err := splitReport([]byte(`{"minimization":{},"minimization":{}}`)); err == nil {
		t.Fatal("duplicate annotation accepted")
	}
}
