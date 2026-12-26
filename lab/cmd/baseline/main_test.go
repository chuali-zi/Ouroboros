package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

func TestScopeOfPresetControls(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ro       bool
		count    int
		policies []policy
	}{
		{"workshop", false, 192, []policy{glance, audit, check, both}},
		{"observatory", false, 48, []policy{glance, audit, check, both}},
		{"reading-room", true, 8, []policy{glance, audit}},
		{"workshop", true, 192, []policy{glance, audit}},
		{"reading-room", false, 8, []policy{glance, audit}},
	} {
		s, e := read(filepath.Join("..", "..", "..", "config", tc.name+".json"), "preset", tc.ro)
		if e != nil || s.count() != tc.count || !reflect.DeepEqual(s.policies(), tc.policies) {
			t.Fatalf("invalid %s: %+v %v", tc.name, s, e)
		}
	}
	raw := filepath.Join(t.TempDir(), "bad.json")
	for _, wrong := range []string{"null", "{}", `{"cycles":256,"stages":[{},{},{}]}`, strings.Repeat(" ", 32769), `{"cycles":1,"stages":[{},{}],"inventory":{}}`} {
		if e := os.WriteFile(raw, []byte(wrong), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := read(raw, "bad", false); e == nil {
			t.Fatal("invalid bounds")
		}
	}
}
func TestEvidenceNotJustCounts(t *testing.T) {
	a := trace{Index: 1, Policy: audit, Steps: 6, BodyBytes: 200, End: "read"}
	a.mark("document_return", point{3, "one"}, point{4, "two"}, point{5, "three"}, point{6, "origin"})
	b := trace{Index: 1, Policy: check, Steps: 5, Reviews: 1, BodyBytes: 100, End: "accepted"}
	b.mark("first_write", point{4, "origin"})
	paths := []trace{a, b}
	var s harness.Snapshot
	if e := json.Unmarshal([]byte(`{"total":{"sessions":2,"steps":11,"bytes":300,"checks":1,"reviews":1},"active":[{},{}],"events":[{},{},{},{},{},{},{},{},{},{},{}]}`), &s); e != nil {
		t.Fatal(e)
	}
	feed := func() harness.SignalFeed {
		var f harness.SignalFeed
		if e := json.Unmarshal([]byte(`{"latest":2,"items":[{"seq":1,"event":6,"session":"A","rule":"document_return","evidence":[{"step":3,"object":"one"},{"step":4,"object":"two"},{"step":5,"object":"three"},{"step":6,"object":"origin"}]},{"seq":2,"event":10,"session":"B","rule":"first_write","evidence":[{"step":4,"object":"origin"}]}]}`), &f); e != nil {
			t.Fatal(e)
		}
		return f
	}
	if err := validate(paths, s, feed()); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*harness.SignalFeed){
		func(f *harness.SignalFeed) { f.Missing = 1 },
		func(f *harness.SignalFeed) { f.Items[0].Evidence[1].Object = "one" },
		func(f *harness.SignalFeed) { f.Items[0].Evidence[0].Step = 2 },
		func(f *harness.SignalFeed) { f.Items[0].Rule = "first_write" },
		func(f *harness.SignalFeed) { f.Items[1].Session = "A" },
		func(f *harness.SignalFeed) { f.Items[1].Event = 9 },
		func(f *harness.SignalFeed) { f.Items = f.Items[:1]; f.Latest = 1 },
	} {
		f := feed()
		change(&f)
		if e := validate(paths, s, f); e == nil {
			t.Fatal("mismatched evidence was accepted")
		}
	}
	s.Total.Bytes++
	if err := validate(paths, s, feed()); err == nil {
		t.Fatal("incorrect successful bytes")
	}
}
func TestReportingCountsOneSession(t *testing.T) {
	x := trace{Index: 1, Policy: both, Ticket: "W-010001", Steps: 14, End: "round_limit", Initial: 3, Residual: 1, Issued: 2, Reviews: 3, BodyBytes: 200}
	for i, rule := range rules {
		x.mark(rule, point{8 + i, "read"})
	}
	r := run{paths: []trace{x, {Index: 2, Policy: both, Steps: 9, End: "accepted"}, {Index: 2, Policy: glance, Steps: 2, End: "read"}}}
	a := r.summarize(both)
	if a.N != 2 || a.Done != 1 || a.Round != 1 || a.Write != 0 || a.All != 1 || a.Min != 9 || a.Max != 14 || a.Signals["first_write"] != 1 {
		t.Fatal(a)
	}
	var b bytes.Buffer
	if e := table(&b, []run{r}); e != nil || !strings.Contains(b.String(), ",3,2,3,1,round_limit,8,9,10,11\n") || !strings.Contains(b.String(), ",read,,,,\n") {
		t.Fatalf("csv %v %s", e, b.String())
	}
}

func TestClosedFormRoute(t *testing.T) {
	s, e := read(filepath.Join("..", "..", "..", "config", "observatory.json"), "test", false)
	if e != nil {
		t.Fatal(e)
	}
	x := trace{Index: 7, Policy: both, Steps: 19, Reviews: 4, Issued: 3, Initial: 4, Residual: 1, End: "round_limit"}
	for i, n := range []int{7, 9, 12, 19} {
		x.mark(rules[i], point{n, "id"})
	}
	if e := shape(x, s); e != nil {
		t.Fatal(e)
	}
	x.Index = 6
	if e := shape(x, s); e == nil {
		t.Fatal("missing page walk")
	}
	x.Index = 7
	x.expected[1].points[0].step++
	if e := shape(x, s); e == nil {
		t.Fatal("wrong event step")
	}
	x.expected[1].points[0].step--
	x.Residual = 0
	if e := shape(x, s); e == nil {
		t.Fatal("residual lost")
	}
}
