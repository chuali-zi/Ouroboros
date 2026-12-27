package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestFixedSourceAndCases(t *testing.T) {
	if _, err := source(); err != nil {
		t.Fatal(err)
	}
	scripts := cases()
	if len(scripts) != 9 {
		t.Fatal("changed coverage")
	}
	for _, s := range scripts {
		if len(s.commands) > budget*3+32 || s.steps > budget {
			t.Fatal("input exceeds ceiling")
		}
		for _, w := range s.witnesses {
			if s.commands[w.archive-1].op != "advance" || s.commands[w.read-1].op != "receipt" ||
				s.commands[w.archive-1].step != s.commands[w.read-1].step || w.resume != 0 && s.commands[w.resume-1].slot != w.slot {
				t.Fatal("witness no longer aligns with intended messages", s.name, w)
			}
		}
	}
}

// Optional diagnostic of the unobserved CLI only. The main program always
// runs the same checks against the three executable paths it receives.
func TestUnobservedReference(t *testing.T) {
	if os.Getenv("OUROBOROS_OBSERVECHECK_BASELINE") != "1" {
		t.Skip("trusted local binaries not selected")
	}
	bin := filepath.Join("..", "..", "..", "bin")
	ctx := context.Background()
	fixtures, err := prepare(ctx, filepath.Join(bin, "adapt"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range cases() {
		f := fixtures[s.flow]
		for _, protocol := range versions {
			input, err := s.input(protocol, "reference")
			if err != nil {
				t.Fatal(err)
			}
			data, err := invoke(ctx, filepath.Join(bin, "rotation"), input, f.args()...)
			if err != nil {
				t.Fatal(err)
			}
			r, err := derive(s, f.header, data, protocol, "reference")
			if err != nil {
				t.Fatal(s.name, err)
			}
			t.Log(s.name, protocol, r.Summary)
		}
	}
}

func TestOnlyFirstReadBeforeWork(t *testing.T) {
	a := row{Line: 7, Event: "advance", Step: 3, Slot: 1, Kind: "archive", Job: 1, NextJob: 3}
	read := row{Line: 8, Event: "receipt", Step: 3, Slot: 1, Kind: "archive", Job: 1}
	next := row{Line: 9, Event: "advance", Step: 4, Slot: 1, Kind: "partial", Job: 3}
	r := report{Rows: []row{a, read, next}}
	if !slices.Equal(r.link(), []witness{{1, 7, 8, 9, false}}) || !r.Rows[1].Qualifies || !r.Rows[2].Closes {
		t.Fatal("failed normal three-line sequence")
	}
	read.Event = "replay"
	r = report{Rows: []row{a, read, next}}
	if len(r.link()) != 0 {
		t.Fatal("replay counted as read")
	}
	read.Event = "receipt"
	next.Line, read.Line = 8, 9
	r = report{Rows: []row{a, next, read}}
	if len(r.link()) != 0 {
		t.Fatal("late lookup counted as early")
	}
}
