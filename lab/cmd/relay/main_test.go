package main

import (
	"bytes"
	"strings"
	"testing"
)

const sample = `{"status":"applied","step":1,"limit":4,"returns":0,"stock":[27,17,12,8],"phase":"ready","receipt":{"step":1,"from":0,"units":1,"after":[27,17,12,8]}}
{"status":"applied","step":2,"limit":4,"returns":0,"stock":[27,16,13,8],"phase":"ready","receipt":{"step":2,"from":1,"units":1,"after":[27,16,13,8]}}
{"status":"applied","step":3,"limit":4,"returns":0,"stock":[27,16,12,9],"phase":"ready","receipt":{"step":3,"from":2,"units":1,"after":[27,16,12,9]}}
{"status":"applied","step":4,"limit":4,"returns":1,"stock":[28,16,12,8],"phase":"full","receipt":{"step":4,"from":3,"units":1,"after":[28,16,12,8]}}
`

func TestSeparateChangeFromNovelty(t *testing.T) {
	rows, e := verify(strings.NewReader(sample), single, 4)
	if e != nil || len(rows) != 1 || rows[0] != (point{Turn: 4, Distinct: 4, FirstRepeat: 4, LastNew: 3, Home: 1, Bytes: int64(len(sample))}) {
		t.Fatal(rows, e)
	}
	for _, change := range [][2]string{
		{`"from":0,`, ""},
		{`"returns":0,`, ""},
		{`"returns":1`, `"returns":0`},
		{`"from":1`, `"from":2`},
		{`"after":[27,16,13,8]`, `"after":[27,16,12,9]`},
		{`"units":1`, `"units":2`},
		{`[27,16,12,9]`, `[27,16,13,8]`},
		{`[27,16,12,9]`, `[27,16,12,9,0]`},
		{`"phase":"full"`, `"phase":"ready"`},
		{`"limit":4`, `"limit":5`},
		{"\n", ""},
		{sample, sample + sample},
		{sample, sample[:len(sample)-90]},
	} {
		bad := strings.Replace(sample, change[0], change[1], 1)
		if _, err := verify(strings.NewReader(bad), single, 4); err == nil {
			t.Fatalf("accepted %q -> %q", change[0], change[1])
		}
	}
}

func TestScriptOrders(t *testing.T) {
	var w bytes.Buffer
	if writeOrders(&w, single, 4) != nil || w.String() != "1 0 1\n2 1 1\n3 2 1\n4 3 1\n" {
		t.Fatal(w.String())
	}
	w.Reset()
	if writeOrders(&w, largest, 4) != nil || w.String() != "1 0 7\n2 1 5\n3 0 7\n4 1 5\n" {
		t.Fatal(w.String())
	}
	for i := range names {
		s := sampler(rule(i))
		b := opening
		for j := 1; j <= 2048; j++ {
			k, n := s.order(j, b)
			if k < 0 || k > 3 || n < 1 || n > b[k] || n > capacity[k] {
				t.Fatal(i, j, k, n)
			}
			b[k] -= n
			b[(k+1)%4] += n
		}
	}
}
