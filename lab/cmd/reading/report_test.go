package main

import (
	"bytes"
	"encoding/json"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
	"github.com/chuali-zi/Ouroboros/lab/internal/reading"
	"strings"
	"testing"
	"time"
)

func makeRow(c reading.Card, path string) reading.Row {
	r := reading.Row{Card: c}
	for i, m := range path {
		order := c.Permutation(i)
		choice := ""
		if m != 'x' {
			choice = string("ABC"[strings.IndexRune(order, m)])
		}
		r.Observations = append(r.Observations, reading.Decision{Inference: offline.Inference{Choice: choice, Produced: 1, Prompt: 100, Build: "test"}, Order: order, PromptHash: c.Digest(i), Step: i + 1, Action: c.Action(i, choice), Failed: m == 'x'})
	}
	return r
}
func TestReadAndReport(t *testing.T) {
	var data bytes.Buffer
	c := reading.Card{Arm: "C", Pair: 1, Batch: 17, Order: "vbs", Output: "H-a", Reference: "H-b"}
	d := c
	d.Arm = "D"
	d.Reference = d.Output
	deck := []reading.Card{d, c}
	h := strings.Repeat("a", 64)
	enc := json.NewEncoder(&data)
	if err := enc.Encode(metadata{reading.Design, "test", h, h, h, reading.DeckHash(deck), 2, 1, time.Unix(1, 0)}); err != nil {
		t.Fatal(err)
	}
	for _, r := range []reading.Row{makeRow(d, "vvv"), makeRow(c, "vb")} {
		if e := enc.Encode(r); e != nil {
			t.Fatal(e)
		}
	}
	a, _, e := parse(bytes.NewReader(data.Bytes()), deck)
	if e != nil {
		t.Fatal(e)
	}
	if a.main.diff() != 1 || a.main.c.batch != 1 || a.main.c.reach[0] != 1 || a.main.c.reach[1] != 0 || a.min != 1 || a.max != 1 || a.shared != 2 || a.choices != 5 || a.promptTokens != 500 {
		t.Fatal(a.main)
	}
	var table bytes.Buffer
	if err := csvReport(&table, []analysis{a}); err != nil || !strings.Contains(table.String(), "+100.00") {
		t.Fatal("csv", err)
	}
	a.pair(makeRow(d, "s"), makeRow(c, "vvx"))
	if a.min != 0 || a.max != 1 || a.main.n != 1 || a.failures != 1 {
		t.Fatal("extremes")
	}
	for _, bad := range []string{data.String() + "{}\n", strings.Replace(data.String(), `"step":1`, `"step":2`, 1), strings.Replace(data.String(), `"prompt_sha256":"`, `"prompt_sha256":"1`, 1), strings.Replace(data.String(), `"choice":"A"`, `"choice":"C"`, 1)} {
		if _, _, err := parse(strings.NewReader(bad), deck); err == nil {
			t.Error("accepted tampered row")
		}
	}
}
