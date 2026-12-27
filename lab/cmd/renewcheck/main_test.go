package main

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDesignAndPinnedInputs(t *testing.T) {
	f, err := fixtures(filepath.Join("..", "..", "..", "examples"))
	if err != nil {
		t.Fatal(err)
	}
	book := samples(f)
	seen := map[string]bool{}
	for _, c := range design() {
		if seen[c.id] || c.id == "" || c.condition == "" || c.validate(book) != nil {
			t.Fatal("invalid condition", c.id)
		}
		seen[c.id] = true
		if c.status == "invalid" && (c.links != "" || c.evidence == "") || c.status != "invalid" && c.links == "" {
			t.Fatal("missing or contradictory expectation", c.id)
		}
		if c.status != "invalid" && book[c.next].events != (c.quality != "-") {
			t.Fatal("quality specification", c.id)
		}
	}
	if len(seen) != 39 {
		t.Fatal("matrix size", len(seen))
	}
	if book["sequence"].input == book["time"].input || book["sequence"].reference != book["time"].reference {
		t.Fatal("time/ordinal controls disagree")
	}
	if book["margin"].reference != book["ordinary-margin"].input {
		t.Fatal("missing evidence control differs")
	}
	for name, want := range map[string][2]int{"both": {6, 3}, "one-pump": {1, 3}, "two-trucks": {6, 2}, "weak": {2, 3}} {
		rows, e := csv.NewReader(strings.NewReader(book[name].input)).ReadAll()
		if e != nil {
			t.Fatal(e)
		}
		count := map[string]int{}
		for _, r := range rows[1:] {
			if r[4] == "归档" {
				count[r[3]]++
			}
		}
		if count["井下排水泵"] != want[0] || count["矿用自卸车"] != want[1] {
			t.Fatal(name, count)
		}
	}
	for mode, n := range map[string]int{"full": 6, "margin": 4, "below": 3} {
		rows, e := csv.NewReader(strings.NewReader(book[mode].input)).ReadAll()
		if e != nil {
			t.Fatal(e)
		}
		backed := map[string]bool{}
		for _, r := range rows[1:] {
			if r[5] == "18" {
				backed[r[1]] = true
			}
		}
		if len(backed) != n || len(rows) != 25 {
			t.Fatal("wrong load denominator", mode, len(backed))
		}
	}
}

func TestDigestAndEvidenceAreIndependent(t *testing.T) {
	dir := t.TempDir()
	for name, data := range map[string]string{"scenario.json": "S", "review.json": "R"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t1, e := readTree(dir)
	if e != nil || t1.digest() != "20d7ba0493b500d76317f66cdd911209401c252172b169fa9e51f8c7f2b201aa" {
		t.Fatal("batch framing changed", e)
	}
	if err := os.Mkdir(filepath.Join(dir, "empty"), 0700); err != nil {
		t.Fatal(err)
	}
	t2, e := readTree(dir)
	if e != nil || t1.equal(t2) {
		t.Fatal("an empty directory must count as a change", e)
	}
	t2.files["review.json"] = "r"
	if t1.digest() == t2.digest() {
		t.Fatal("review bytes ignored")
	}
}

func TestNoDigestOnlyBypass(t *testing.T) {
	target := trial{status: "review", links: "1>1:same/=", quality: "load", evidence: "附件数"}
	const response = `{"schema":"ouroboros-renew-v1","source":"events","status":"review","reasons":["缺少附件数"],"exportable":false,"quality":{"missing_load":true,"missing_shift":false},"before":[{"index":1,"scenario_sha256":"s","review_sha256":"r"}],"after":[{"index":1,"scenario_sha256":"s","review_sha256":"r"}],"matches":[{"from":1,"to":1,"verdict":"same"}],"baseline_sha256":"z","candidate_sha256":"z"}`
	b := batch{digest: "z", flows: []flow{{Index: 1, ScenarioHash: "s", ReviewHash: "r"}}}
	for _, tc := range []struct{ before, after, failure string }{
		{"z", "z", ""},
		{`"missing_load":true`, `"missing_load":false`, "event quality"},
		{`"exportable":false,`, "", "exportable"},
		{`"to":1`, `"to":2`, "bad link index"},
		{`"candidate_sha256":"z"`, `"candidate_sha256":"w"`, "batch hashes"},
		{`"review_sha256":"r"`, `"review_sha256":"a"`, "old control pairs"},
		{"缺少附件数", "待确认", "evidence 附件数"},
	} {
		var p report
		if err := json.Unmarshal([]byte(strings.Replace(response, tc.before, tc.after, 1)), &p); err != nil {
			t.Fatal(err)
		}
		r := row{trial: target}
		r.audit(p, b, b, true)
		if tc.failure == "" && len(r.problems) != 0 || tc.failure != "" && !slices.Contains(r.problems, tc.failure) {
			t.Fatal("expectation not enforced", tc, r.problems)
		}
	}
}
