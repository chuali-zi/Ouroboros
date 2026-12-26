package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/inventory"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

func fixture(t *testing.T) ([]card, string, []record) {
	t.Helper()
	var rows []inventory.Case
	for i := 97; i <= 192; i++ {
		pending := i % 5
		rows = append(rows, inventory.Case{Index: i, Listed: i, Counted: i - pending})
		if pending != 0 {
			rows = append(rows, inventory.Case{Index: i, Round: 1, Listed: i, Counted: i})
		}
	}
	cards, h, e := deck(rows)
	if e != nil {
		t.Fatal(e)
	}
	var results []record
	for _, c := range cards {
		// Always opt out in R and always choose the correct letter in P.
		want := byte('s')
		if c.Display {
			want = c.correct()
		}
		letter := string(rune('A' + strings.IndexByte(c.Order, want)))
		results = append(results, record{card: c, Inference: offline.Inference{Choice: letter, Prompt: 120, Produced: 1, Build: "abc"}})
	}
	return cards, h, results
}

func TestBalanceAndMissing(t *testing.T) {
	cs, _, results := fixture(t)
	if len(cs) != 576 {
		t.Fatal(len(cs))
	}
	for i := 0; i < len(cs); i += 2 {
		x, y := cs[i], cs[i+1]
		if x.Display == y.Display || x.Pair != y.Pair || x.Order != y.Order || x.Source != y.Source || x.Complete != y.Complete || x.SHA == y.SHA || strings.Contains(x.Text, "待核量") != x.Display {
			t.Fatal("unpaired")
		}
	}
	all := summarize(results)
	for i, n := range []int{288, 144, 144, 96, 96, 96, 288} {
		r := all[i]
		if r.n != n || r.exitR != n || r.pOnly != n || r.diff(r.p-r.r) != 100 || r.bounds(r.low) != 100 {
			t.Fatal(i, r)
		}
	}
	j := 0
	if !results[0].Display {
		j = 1
	}
	results[j].Failed = true
	results[j].Choice = ""
	s := summarize(results)[0]
	if s.failed != 1 || s.n != 287 || s.low != 287 || s.high != 288 {
		t.Fatal(s)
	}
}
func TestFrozenRead(t *testing.T) {
	cards, h, rows := fixture(t)
	m := metadata{Design: design, Model: "test", Product: h, Weights: h, Runtime: h, Deck: h, Rows: len(rows), Threads: 2, Started: time.Now()}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.Encode(m)
	for _, r := range rows {
		enc.Encode(r)
	}
	if _, _, e := readRows(bytes.NewReader(b.Bytes()), cards, h); e != nil {
		t.Fatal(e)
	}
	for _, bad := range [][]byte{append(bytes.Clone(b.Bytes()), []byte("{}\n")...), b.Bytes()[:b.Len()/2], bytes.Replace(b.Bytes(), []byte(cards[1].SHA), []byte("missing"), 1), bytes.Replace(b.Bytes(), []byte(`"choice":"`), []byte(`"choice":"X`), 1)} {
		if _, _, e := readRows(bytes.NewReader(bad), cards, h); e == nil {
			t.Fatal("invalid input accepted")
		}
	}
}
