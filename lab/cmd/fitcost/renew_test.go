package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRenewCost(t *testing.T) {
	const source = "../../results/renew-cost.txt"
	var out bytes.Buffer
	if e := run([]string{"-renew", source}, &out); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(out.Bytes(), read(t, "../../results/renew-cost.md")) {
		t.Fatal("batch comparison cost changed")
	}
	for _, s := range []string{"91fb97eed511fe38407a4d68d5f561aad605d764755aec2e4920e447e8d11d9f", "9.034197", "11.068998", "3.288493", "6.020314", "61.018215", "85.202033"} {
		if !strings.Contains(out.String(), s) {
			t.Fatal(s)
		}
	}
	in := string(read(t, source))
	for _, change := range [][2]string{{"PASS", "FAIL"}, {"input-B/op", "B/op"}, {"2898", "2897"}, {"8.000", "2.000"}, {"double/v1", "events/v1"}, {"11937306", "0"}, {"linux", "other"}, {"flows/op", "steps/op"}} {
		out.Reset()
		changed := strings.Replace(in, change[0], change[1], 1)
		if changed == in || renewalReport(&out, []byte(changed)) == nil || out.Len() > 0 {
			t.Fatal("accepted changed data", change)
		}
	}
}
