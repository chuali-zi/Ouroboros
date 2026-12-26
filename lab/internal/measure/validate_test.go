package measure

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func example() []Report {
	start := time.Unix(1, 0)
	a := Report{Phase: "started", At: start, Started: start, Product: "Ouroboros v0.3.0", SHA: strings.Repeat("a", 64)}
	b := a
	b.At = start.Add(time.Second)
	b.Pairs = 1
	b.Phase = "draining"
	b.Steps = 12
	b.Bytes = 1000
	b.Reviews = 1
	b.Replays = 1
	b.Ring = 12
	b.Expected404 = 1
	b.Occupied = 2
	b.PeakRSS = 10
	b.RSS = 8
	b.Median = 10
	b.P95 = 100
	b.P99 = 110
	b.Max = 101
	c := b
	c.At = start.Add(7 * time.Second)
	c.Phase = "finished"
	c.Ring = 14
	c.Expired = 2
	c.Occupied = 0
	c.Swept = true
	return []Report{a, b, c}
}
func input(rows []Report) *bytes.Buffer {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for _, x := range rows {
		_ = enc.Encode(x)
	}
	return &b
}
func TestCumulativeLogs(t *testing.T) {
	r := example()
	s, e := Analyze(input(r), false)
	if e != nil || s.Samples != 3 || s.LowRSS != 8 || s.MaxActive != 2 || s.LargestGap != 6*time.Second || s.Final.Pairs != 1 || s.Final.Steps != 12 {
		t.Fatal(s, e)
	}
	if _, e := Analyze(input(r[:2]), false); e == nil {
		t.Fatal("partial accepted as final")
	}
	if _, e := Analyze(input(r[:2]), true); e != nil {
		t.Fatal(e)
	}
	for i, change := range []func(*Report){
		func(x *Report) { x.Ring++ }, func(x *Report) { x.Product = "Ouroboros v0.4.0" }, func(x *Report) { x.Occupied++ }, func(x *Report) { x.Bytes-- }, func(x *Report) { x.Phase = "failed" }, func(x *Report) { x.P95 = 0 }, func(x *Report) { x.Swept = false }, func(x *Report) { x.Max = 30 }, func(x *Report) { x.At = time.Unix(0, 0) }, func(x *Report) { x.Error = "error" },
	} {
		seq := example()
		change(&seq[2])
		if _, e := Analyze(input(seq), false); e == nil {
			t.Error("changed log accepted", i)
		}
	}
}
