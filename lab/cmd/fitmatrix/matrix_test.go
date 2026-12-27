package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// The ordinary test suite checks all locally generated inputs against
// the stored table. Only -check starts the separate adapter process.
func TestPinnedGrid(t *testing.T) {
	data, e := os.ReadFile("../../results/fitmatrix.csv")
	if e != nil {
		t.Fatal(e)
	}
	rows, e := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if e != nil {
		t.Fatal(e)
	}
	set := cases()
	if len(set) != 240 || len(rows) != 1+len(set)*len(modes) {
		t.Fatal("coverage changed")
	}
	seen := map[string]bool{}
	sent := map[string]bool{}
	for i, x := range set {
		if seen[x.id] || (x.refusal != "") != (len(x.flows) == 0) {
			t.Fatal("ambiguous label", x.id)
		}
		if x.equivalent != "" && !seen[x.equivalent] {
			t.Fatal("unknown reference import", x.id)
		}
		if len(x.references) > 0 {
			if len(x.references) != len(x.flows) {
				t.Fatal("missing references", x.id)
			}
			for _, id := range x.references {
				if !seen[id] {
					t.Fatal("unknown single-profile reference", id)
				}
			}
		}
		seen[x.id] = true
		var first string
		for j, m := range modes {
			row := rows[1+i*len(modes)+j]
			data, n, e := x.source.encode(m)
			if e != nil || len(data) > 1<<20 || n > 4096 {
				t.Fatal(x.id, m, e)
			}
			if j == 0 {
				first = digest(data)
				key := x.option + "/" + first
				if sent[key] {
					t.Fatal("duplicate test input and option", x.id)
				}
				sent[key] = true
			}
			if row[0] != x.id || row[3] != m || row[4] != x.option || row[5] != fmt.Sprint(n) || row[6] != digest(data) ||
				row[7] != decision(x.flows, x.refusal) || row[9] != x.sector || row[11] != labels(x.flows) ||
				row[15] != fmt.Sprint(first == digest(data)) {
				t.Fatal("source or label drift", x.id, m)
			}
			if m == "identity" && len(x.source.rows) > 0 && digest(data) == first {
				t.Fatal("unchanged identities", x.id)
			}
		}
	}
}

// Exercise the checker independently of the adapter. Give it a plausible
// synthetic workflow and then introduce one inconsistency at a time.
func TestInspectDisagreements(t *testing.T) {
	want := choices[0]
	tc := &trial{source: table(want.anchors).add(want.right), sector: "mining", method: headers, flows: []flow{want.b}}
	raw := `{
      "version":"fit-mining-v1","title":"矿区设备巡检台","site":"交接室 · 通用交接",
      "lines":["矿用运输车 · 甲组","矿用运输车 · 乙组"],
      "stages":[
        {"title":"班次交接","checks":["核对交班清单","复查当班设备目录"],"note":"交班清单 当班设备目录"},
        {"title":"运输交接","checks":["核对运输交接联","复查当班派车记录"],"note":"运输交接联 当班派车记录 交班清单"},
        {"title":"交接归档","checks":["核对班次归档目录","复查设备交接签注"],"note":"班次归档目录 设备交接签注 运输交接联"}],
      "trail":{"stations":["交班岗","运输记录岗","矿区档案岗"]},
      "inventory":{"max_pending":4,"per_check":1},
      "followup":{"rounds":4,"checks":[
        {"label":"复核交班清单","note":"当班设备目录"},
        {"label":"复核运输交接联","note":"当班派车记录"},
        {"label":"复核班次归档目录","note":"设备交接签注"}]}}`
	for _, c := range []struct{ from, to, issue string }{
		{"", "", ""},
		{"矿用运输车", "排水泵组", "对象误配"},
		{"运输记录岗", "泵房记录岗", "岗位、单据或交接依据不符"},
		{"当班派车记录 交班清单", "当班派车记录", "岗位、单据或交接依据不符"},
		{"矿区设备巡检台", "院内设备交接台", "行业标识冲突"},
		{`"per_check":1`, `"per_check":2`, "附件档与循环规则不符"},
		{"通用交接", "三班交接", "班次标签与场景不符"},
		{"运输交接", "排水复核", "环节顺序误配"},
	} {
		body := []byte(strings.ReplaceAll(raw, c.from, c.to))
		reviewBytes, e := json.Marshal(review{Industry: "矿业", Code: "mining", Basis: headers, Variant: 1, ID: digest(body)[:16],
			Assets: "至少三张不同工单支持的类别", Process: "多张工单一致的环节顺序", Load: small, Shifts: one})
		if e != nil {
			t.Fatal(e)
		}
		var o observed
		o.inspect(tc, map[string][]byte{"scenario.json": body, "review.json": reviewBytes})
		if (c.issue == "" && len(o.issues) > 0) || (c.issue != "" && !slices.Contains(o.issues, c.issue)) {
			t.Fatal(c.from, o.issues)
		}
	}
}

func TestSealCoversAllStreams(t *testing.T) {
	base, seen := seal(true, []byte("ok"), nil, map[string][]byte{"a": []byte("scene")})
	if seen {
		t.Fatal("unexpected marker")
	}
	for _, x := range []struct{ a, b, key, body string }{
		{marker, "", "a", "scene"}, {"ok", marker, "a", "scene"}, {"ok", "", marker, "scene"}, {"ok", "", "a", marker},
	} {
		changed, seen := seal(true, []byte(x.a), []byte(x.b), map[string][]byte{x.key: []byte(x.body)})
		if !seen || base == changed {
			t.Fatal(x)
		}
	}
	if refusal([]byte("unexpected")) == mixed {
		t.Fatal("generic failure cannot count as a conflict")
	}
}
