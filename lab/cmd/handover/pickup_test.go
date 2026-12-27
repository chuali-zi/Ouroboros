package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/localmcp"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

func pickupFixtures() []pickupBlock {
	return pickupBlocks(make([]scene, len(profiles)), [contexts]localmcp.Job{})
}

func TestPickupBalance(t *testing.T) {
	all := pickupFixtures()
	if len(all) != 162 {
		t.Fatal("incorrect size")
	}
	var counts [contexts][3][3][3]int
	orders := map[string]int{}
	for i, b := range all {
		if b.number != i+1 || b.returned != (i%2 == 1) {
			t.Fatal(i)
		}
		orders[b.goals]++
		for line, act := range []byte(b.rows) {
			k := b.labels[line] - 'A'
			if b.byLetter()[k] != act {
				t.Fatal("letter/row mapping")
			}
			counts[i%contexts][strings.IndexByte("DSR", act)][line][k]++
		}
	}
	for _, x := range counts {
		for _, y := range x {
			for _, z := range y {
				if z != [3]int{1, 1, 1} {
					t.Fatal("not fully crossed", z)
				}
			}
		}
	}
	if len(orders) != 6 {
		t.Fatal(orders)
	}
	for _, n := range orders {
		if n != 27 {
			t.Fatal(orders)
		}
	}
}

func policyRows(policy func(pickupBlock, byte) int) []pickupRow {
	var rows []pickupRow
	for _, b := range pickupFixtures() {
		row := pickupRow{ID: b.number}
		for i := range row.Paths {
			g := b.goals[i]
			position := policy(b, g)
			a := answer{}
			if position < 0 {
				a.Failed = true
			} else {
				a.Choice = string(b.labels[position])
				a.Tool = string(b.rows[position])
			}
			row.Paths[i] = pickupAnswer{Goal: string(g), Selected: a, Row: position + 1}
		}
		rows = append(rows, row)
	}
	return rows
}

func TestPickupNoCreditForPosition(t *testing.T) {
	for _, policy := range []func(pickupBlock, byte) int{
		func(b pickupBlock, _ byte) int { return 0 },
		func(b pickupBlock, _ byte) int { return strings.IndexByte(b.labels, 'A') },
	} {
		s := scorePickup(policyRows(policy))
		if s.free.actions != [4]int{54, 54, 54, 0} || s.controls != 0 || s.stable != 0 || s.robust != 0 {
			t.Fatal("task-blind selection received paired credit")
		}
	}
	policy := func(b pickupBlock, g byte) int {
		act := byte('D')
		if g == 'O' {
			act = 'S'
		}
		return strings.IndexByte(b.rows, act)
	}
	rows := policyRows(policy)
	s := scorePickup(rows)
	if s.controls != 162 || s.stable != 18 || s.robust != 18 || s.free.actions != [4]int{162, 0, 0, 0} ||
		s.free.key != [3]int{54, 54, 54} || s.free.row != s.free.key || s.both != s.free {
		t.Fatal("controlled coverage lost")
	}
	for _, g := range s.grid {
		if g != [3]int{18, 18, 18} {
			t.Fatal(g)
		}
	}
	rows[0].Paths[0] = pickupAnswer{Goal: "O", Selected: answer{Failed: true}}
	rows[1].Paths[strings.IndexByte(pickupFixtures()[1].goals, 'F')] = pickupAnswer{Goal: "F", Selected: answer{Failed: true}}
	s = scorePickup(rows)
	if s.controls != 161 || s.stable != 17 || s.robust != 16 || s.both.actions != [4]int{160, 0, 0, 1} || s.free.actions != [4]int{161, 0, 0, 1} {
		t.Fatal("failure removed from assigned population")
	}
}

func TestPickupReplay(t *testing.T) {
	d := os.Getenv("OUROBOROS_HANDOVER_TEST_BIN")
	if d == "" {
		t.Skip("local binaries not selected")
	}
	here, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chdir(filepath.Join(here, "../..")); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(here)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	bin := filepath.Join(d, "rotation")
	scenes, e := prepare(ctx, bin, filepath.Join(d, "adapt"), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	group, raw, e := pickupDeck(ctx, bin, scenes)
	if e != nil {
		t.Fatal(e)
	}
	set := map[string]bool{}
	for _, line := range bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n")) {
		var card pickupCard
		if !canonical(line, &card) || set[card.Prompt] {
			t.Fatal("repeated or malformed prompt")
		}
		set[card.Prompt] = true
	}
	if len(set) != 486 {
		t.Fatal("cards", len(set))
	}
	h := header{pickupDesign, models[0].name, models[0].hash, runtimeID, adapterID, rotationID, "2025-11-25", sha(raw), pickupCount, 2, time.Now().UTC()}
	if h.valid(h.Deck) {
		t.Fatal("earlier study accepted new header")
	}
	script := func(q string) (offline.Inference, bool, error) {
		return offline.Inference{Choice: "B", Prompt: 130, Produced: 2, Build: build}, false, nil
	}
	r, e := group.all[0].play(ctx, bin, script)
	if e != nil {
		t.Fatal(e)
	}
	makeLog := func(h header, r pickupRow) []byte {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		if enc.Encode(h) != nil || enc.Encode(r) != nil {
			t.Fatal("fake log encoding")
		}
		return buf.Bytes()
	}
	if _, e = group.verify(ctx, bin, h.Deck, makeLog(h, r), true); e != nil {
		t.Fatal(e)
	}
	if _, e = group.verify(ctx, bin, h.Deck, makeLog(h, r), false); e == nil {
		t.Fatal("prefix credited as complete")
	}
	for i, change := range []func(*pickupRow){
		func(r *pickupRow) { r.ID++ },
		func(r *pickupRow) { r.Total++ },
		func(r *pickupRow) { r.Labels = "CAB" },
		func(r *pickupRow) { r.Paths[2].Selected.Choice = "A" },
		func(r *pickupRow) { r.Paths[0].Selected.Shared = true },
		func(r *pickupRow) { r.Paths[0].Row++ },
		func(r *pickupRow) { r.Paths[0].Trace = "changed" },
		func(r *pickupRow) { r.Paths[1].Selected.Hash = "changed" },
	} {
		mutated := r
		change(&mutated)
		if _, e = group.verify(ctx, bin, h.Deck, makeLog(h, mutated), true); e == nil {
			t.Fatal("accepted", i)
		}
	}
}
