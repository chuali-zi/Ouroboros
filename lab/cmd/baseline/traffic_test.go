package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestCostWindowAccounting(t *testing.T) {
	var baseline, log strings.Builder
	baseline.WriteString("profile,digest,index,root,task,steps,success_body_bytes,reviews,issued,first_pending,last_pending,end,document_return,first_write,repeat_order,handover_return\n")
	log.WriteString(measurementHeader + "\n")
	for i := 1; i <= 128; i++ {
		fmt.Fprintf(&baseline, "仪表复核,test,%d,W,核对后办理,13,2000,2,1,1,0,accepted,6,8,,13\n", i)
		for _, n := range intervals {
			if i%n == 0 {
				m := measurement{i, n, i * 13, i * 2000, 80000, 304, 0, 3 * i, min(3*n, 256), max(0, 3*n-256), 5000, 80, 0, 0}
				if e := m.write(&log); e != nil {
					t.Fatal(e)
				}
			}
		}
	}
	raw := log.String()
	txt, e := observationReport(strings.NewReader(raw), strings.NewReader(baseline.String()))
	if e != nil || !strings.Contains(txt, "| 64 | 2 | 192 | 160000 | 10000 | 384 | 0 |") || !strings.Contains(txt, "| 128 | 1 | 384 | 80000 | 5000 | 256 | 128 |") || !strings.Contains(txt, "10240 字节") {
		t.Fatal(txt, e)
	}
	v6 := strings.Replace(raw, measurementHeader, conditionalHeader, 1)
	v6 = strings.ReplaceAll(v6, ",5000,80\n", ",5000,80,304,0,v0.6.0\n")
	next, e := observationReport(strings.NewReader(v6), strings.NewReader(baseline.String()))
	if e != nil || !strings.Contains(next, "Ouroboros v0.6.0") || !strings.Contains(next, "128 次均为 304") || !strings.Contains(next, "observer-v6.csv") {
		t.Fatal(next, e)
	}
	for _, bad := range []string{
		strings.Replace(v6, "80,304,0,", "80,200,0,", 1),
		strings.Replace(v6, "80,304,0,", "80,304,1,", 1),
		strings.Replace(v6, observerBuild, "v0.5.0", 1),
		strings.Replace(v6, ",304,0,v0.6.0", "", 1),
		strings.Replace(raw, "through_sessions,every_sessions", `"through_sessions,every_sessions"`, 1),
		"", raw + "extra", raw[:len(raw)/2],
		strings.Replace(raw, ",304,0,", ",200,0,", 1),
		strings.Replace(raw, ",256,128,", ",256,0,", 1),
		strings.Replace(raw, ",80000,304,", ",0,304,", 1),
		strings.Replace(raw, "1,1,13,", "1,2,13,", 1),
		strings.Replace(raw, "1,1,13,", "1,1,14,", 1),
	} {
		if _, e := observationReport(strings.NewReader(bad), strings.NewReader(baseline.String())); e == nil {
			t.Fatal("bad traffic report accepted")
		}
	}
}
