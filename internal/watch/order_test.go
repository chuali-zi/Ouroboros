package watch

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
)

func TestProjectedOrder(t *testing.T) {
	// Non-tool traffic need not be a handshake. We can disprove readiness
	// in impossible orders without retaining any client data.
	var a analysis
	for n, e := range []string{"silent", "rpc_error", "rpc", "view", "silent", "plan"} {
		if accepted := a.add(n+1, Event{Event: e}); accepted != (e != "view") {
			t.Fatalf("unexpected projection for %s", e)
		}
	}
	if a.report.Summary.Plans != 1 || a.report.Summary.Views != 0 {
		t.Fatal("incorrect counters")
	}
}

func TestCaptureSizeBound(t *testing.T) {
	size := func(v any) int {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return len(b) + 1
	}
	line := 0
	for _, e := range []Event{
		{Event: "advance", Step: 64, Slot: 32},
		{Event: "return", Step: 64, Slot: 32},
		{Event: "refused", Reason: "exhausted"},
		{Event: "receipt", Step: 64},
		{Event: "replay", Step: 64},
		{Event: "rpc_error"},
	} {
		line = max(line, size(e))
	}
	n := 3*MaxLimit + 32
	worst := size(header(nil, nil, MaxLimit)) + n*line + size(Footer{"eof", n, digest(nil)})
	if worst > MaxBytes {
		t.Fatalf("worst case %d", worst)
	}
}

// Give mutations a new digest so the fuzzer reaches semantic validation.
func FuzzWatch(f *testing.F) {
	raw, err := os.ReadFile("../../examples/adapt/mine-branches.csv")
	if err != nil {
		f.Fatal(err)
	}
	templates, err := adapt.AnalyzeAll(raw, "auto")
	if err != nil {
		f.Fatal(err)
	}
	c, err := adapt.Assemble(templates, 1)
	if err != nil {
		f.Fatal(err)
	}
	scenario, review := c.Profiles[0], c.Reviews[0]
	rules, err := approved(scenario, review)
	if err != nil {
		f.Fatal(err)
	}
	head, err := json.Marshal(header(scenario, review, MaxLimit))
	if err != nil {
		f.Fatal(err)
	}
	head = append(head, '\n')
	f.Add([]byte{})
	base := []byte("{\"event\":\"rpc\"}\n{\"event\":\"silent\"}\n")
	for _, e := range []string{`{"event":"view"}`, `{"event":"refused","reason":"invalid"}`, `{"event":"replay","step":1}`, `{"event":"stop","slot":1}`} {
		f.Add([]byte(string(base) + e + "\n"))
	}
	msgs, err := os.ReadFile("../../examples/observe/handover.jsonl")
	if err != nil {
		f.Fatal(err)
	}
	var trace, reply bytes.Buffer
	if _, err = Capture(scenario, review, MaxLimit, bytes.NewReader(msgs), &reply, &trace); err != nil {
		f.Fatal(err)
	}
	sample := trace.Bytes()
	end := bytes.LastIndexByte(sample[:len(sample)-1], '\n')
	f.Add(sample[len(head) : end+1])
	f.Fuzz(func(t *testing.T, events []byte) {
		if len(events) > MaxBytes-512 {
			return
		}
		prefix := append(bytes.Clone(head), events...)
		trailer := Footer{"eof", bytes.Count(events, []byte{'\n'}), digest(prefix)}
		r, _, err := rebuild(scenario, review, rules, prefix, trailer)
		if err != nil {
			if !reflect.DeepEqual(r, Report{}) {
				t.Fatal("partial report on invalid trace")
			}
			return
		}
		if !bytes.HasSuffix(prefix, []byte{'\n'}) || r.Footer != trailer || len(r.Chains) != r.Summary.Followed || r.Summary.Followed > r.Summary.Early || r.Summary.Early > r.Summary.Archives || r.Summary.Archives > r.Summary.Decisions || r.Summary.Decisions > MaxLimit || len(r.Rows)+r.Summary.Other+r.Summary.Silent+r.Summary.Errors != trailer.Lines {
			t.Fatal("invalid count or framing invariant")
		}
		earlier := make(map[int]Row)
		for _, row := range r.Rows {
			if row.Step > MaxLimit || row.Slot > 32 || row.Line < 1 || row.Line > trailer.Lines {
				t.Fatal("unbounded row")
			}
			earlier[row.Line] = row
		}
		for _, c := range r.Chains {
			a, b, d := earlier[c.Archive], earlier[c.Read], earlier[c.Resume]
			if a.Kind != "archive" || a.Step != b.Step || b.Event != "receipt" || !b.Qualifies || !d.Closes || a.Slot != d.Slot || a.NextJob != d.Job || c.Archive >= c.Read || c.Read >= c.Resume {
				t.Fatal("unsubstantiated handover")
			}
		}
	})
}
