package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/chuali-zi/Ouroboros/tools/cycles/audit"
	"github.com/chuali-zi/Ouroboros/tools/recap/evidence"
)

func TestDeepExamples(t *testing.T) {
	templates, err := samples()
	if err != nil || len(templates) != 6 || !bytes.Equal(templates[5], deepRules) {
		t.Fatal("unexpected sample set", err)
	}
	for i, tc := range []struct {
		state    string
		n, steps int
		total    uint64
	}{
		{audit.Clear, 64, 212, 280332},
		{audit.WriteLimit, 23, 82, 106469},
		{audit.RoundLimit, 64, 212, 280354},
	} {
		b := templates[i+2]
		raw, err := deepSample(tc.state)
		if err != nil || !bytes.Equal(b, raw) || bytes.Contains(b, []byte("example-deep-")) {
			t.Fatal("nondeterministic or private data", err)
		}
		var example evidence.Export
		if json.Unmarshal(raw, &example) != nil {
			t.Fatal("invalid example export")
		}
		s := example.Snapshot
		if s.Total.Bytes != tc.total || len(s.Events) != tc.steps || s.Total.Reviews != uint64(tc.n+1) || s.Total.Errors != 1 || s.Total.Replays != 1 || s.Total.Issued != uint64(tc.n) {
			t.Fatal("inconsistent example", s.Total)
		}
		for _, ev := range s.Events {
			if ev.Session != "DEMO-01" {
				t.Fatal("unredacted session")
			}
		}
		report, err := audit.Read(b, templates[5])
		if err != nil || !report.Demo || len(report.Chains) != 1 {
			t.Fatal("unexpected projection", err)
		}
		c := report.Chains[0]
		if c.State != tc.state || c.Listed != 69 || len(c.Steps) != tc.n+1 || c.Steps[0].Counted != 5 || c.Steps[0].Replays != 1 {
			t.Fatal(c.State)
		}
		for k, v := range c.Steps {
			if k > 0 && (v.Gained != 1 || v.Counted != 5+k || v.Issued != 3+3*k || v.Opened != 4+3*k || v.Reviewed != 6+3*k) {
				t.Fatal(k, v)
			}
		}
	}
	if _, err := deepSample("unknown"); err == nil {
		t.Fatal("unknown ending")
	}
}
