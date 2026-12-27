package main

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestOmissionCost(t *testing.T) {
	var b strings.Builder
	head := header
	head[2] = "pkg: github.com/chuali-zi/Ouroboros/internal/renew"
	b.WriteString(strings.Join(head[:], "\n") + "\n")
	for _, c := range omissionCases {
		for _, f := range []string{"false", "true"} {
			for i := 1; i <= repeats; i++ {
				fmt.Fprintf(&b, "BenchmarkSensitivity/%s/%s\t17\t%d ns/op\t%s input-B/op\t99 B/op\t7 allocs/op\n", c.key, f, 1000000*i, c.size)
			}
		}
	}
	b.WriteString("PASS\n")
	raw := b.String()
	var report bytes.Buffer
	if e := sensitivityReport(&report, []byte(raw)); e != nil || strings.Count(report.String(), "3.000000 | 1.000000–5.000000") != 10 {
		t.Fatal(e, report.String())
	}
	for _, m := range []string{"", raw[:len(raw)-1], raw + "EXTRA\n", strings.Replace(raw, "false", "true", 1), strings.Replace(raw, "215618", "215619", 1), strings.Replace(raw, "99 B/op", "00 B/op", 1), strings.Replace(raw, "ns/op", "ms/op", 1), strings.Replace(raw, "1000000", "NaN", 1)} {
		if sensitivityReport(io.Discard, []byte(m)) == nil {
			t.Fatal("invalid readings accepted")
		}
	}
}
