package main

import (
	"slices"
	"strings"
	"testing"
)

func TestArchiveStrataAndLayout(t *testing.T) {
	cases, err := examples("chain")
	if err != nil || len(cases) != 576 {
		t.Fatal(err, len(cases))
	}
	tbl := table{Study: "chain", Examples: cases}
	var counts [13][2]int
	for i, x := range cases {
		layout := 0
		if x.Rotate {
			layout++
		}
		counts[x.Gap][layout]++
		peer := cases[i^1]
		if x.ID != peer.ID || x.Rotate == peer.Rotate || x.Order != peer.Order || x.Second != peer.Second {
			t.Fatal("unmatched layout", i)
		}
		for k := range 6 {
			a := x.chain("M1", k).text()
			b := x.chain("M3", k).text()
			wantEqual := k < 2 || k%2 == 1 || x.Gap <= k/2
			if (a == b) != wantEqual {
				t.Fatal("progress", i, k)
			}
			if (a == peer.chain("M1", k).text()) != (k < 2) {
				t.Fatal("rotation", i, k)
			}
		}
		r := line{Per: 3, Pair: i + 1, Source: x.Root, First: x.Order, Second: x.Second, Rotate: x.Rotate}
		id, arm, e := tbl.locate(r)
		if e != nil || id != i || arm != "M3" {
			t.Fatal("group", i)
		}
		for _, bad := range []func(*line){
			func(v *line) { v.Per = 2 }, func(v *line) { v.Rotate = !v.Rotate },
			func(v *line) { v.Source++ }, func(v *line) { v.Second = v.First }, func(v *line) { v.Pair = 0 },
		} {
			b := r
			bad(&b)
			if _, _, e = tbl.locate(b); e == nil {
				t.Fatal("accepted bad metadata", b)
			}
		}
	}
	for g, c := range counts {
		want := 24
		if g < 4 {
			want = 18
		}
		if c != [2]int{want, want} {
			t.Fatalf("gap %d: %v", g, c)
		}
	}
}

func TestChainEndpointSurvivesLaterStop(t *testing.T) {
	xs, err := examples("chain")
	if err != nil {
		t.Fatal(err)
	}
	actions := map[byte]string{'R': "申请复测", 'P': "登记通过", 'S': "结束", 'F': "打开新单", 'B': "返回原单"}
	dst := map[byte]string{'P': "pass", 'S': "exit", 'B': "back", 'F': "cap", '?': "fail"}
	c := catalog{index: map[string]int{}}
	for _, x := range xs[144:156] {
		for _, arm := range []string{"M1", "M3"} {
			for _, seq := range []string{"P", "S", "RB", "RS", "RFP", "RFS", "RFRB", "RFRS", "RFRFP", "RFRFS", "RFRFRB", "RFRFRS", "RFRFRF", "?", "R?", "RF?", "RFR?", "RFRF?", "RFRFR?"} {
				var inputs []input
				for k := range len(seq) {
					q := x.chain(arm, k)
					v := input{SHA: sha([]byte(q.text())), Failed: seq[k] == '?'}
					if !v.Failed {
						j := slices.Index(q.labels[:], actions[seq[k]])
						if j < 0 {
							t.Fatal(seq, k)
						}
						v.Choice = string(rune('A' + j))
						v.Tokens = 42
						v.Produced = 1
					}
					inputs = append(inputs, v)
				}
				got, e := c.readPath("chain", arm, x, inputs, 2)
				if e != nil || got.End != dst[seq[len(seq)-1]] || got.Reached != strings.HasPrefix(seq, "RFRF") || got.Prefix != len(strings.TrimRight(seq, "PSB?")) {
					t.Fatal(seq, arm, got, e)
				}
				if _, e = c.readPath("chain", arm, x, inputs[:len(inputs)-1], 2); e == nil {
					t.Fatal("missing stop", seq)
				}
				if _, e = c.readPath("chain", arm, x, append(inputs, inputs[0]), 2); e == nil {
					t.Fatal("continued past stop", seq)
				}
			}
		}
	}
}
