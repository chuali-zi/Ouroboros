package main

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// Compare actions as the reviewer sees them. Prompt IDs and button
// letters alone do not tell whether the chosen operation has changed.
func answers(t *testing.T, c *catalog, p path) []string {
	t.Helper()
	var out []string
	for _, s := range p.Steps {
		prefix := s.Answer + ". "
		for _, line := range strings.Split(c.Prompts[s.Q].Text, "\n") {
			if strings.HasPrefix(line, prefix) {
				out = append(out, strings.TrimPrefix(line, prefix))
			}
		}
	}
	if len(out) != len(p.Steps) {
		t.Fatal("missing chosen operation")
	}
	return out
}

func TestRoutingOutcomeAndTraceAreDifferentMeasures(t *testing.T) {
	c, e := load(os.DirFS("../.."), []string{"routing"})
	if e != nil {
		t.Fatal(e)
	}
	tbl := c.Studies[0]
	if len(tbl.Models) != 3 || len(tbl.Examples) != 576 {
		t.Fatal("unexpected design")
	}
	calls := 0
	for m, r := range tbl.Models {
		var changed, correct, bothReadTwo, servedLater, fullSignals, signalAndSuccess int
		var rotated, vsNote int
		for i, g := range r.Groups {
			for _, p := range g {
				if p.End == "fail" {
					t.Fatal("unexpected failure")
				}
				calls += len(p.Steps)
			}
			if g["F"].Reached != g["L"].Reached {
				t.Fatal("pair outcome differs", i)
			}
			f, l := answers(t, c, g["F"]), answers(t, c, g["L"])
			if !slices.Equal(f, l) {
				changed++
			}
			if g["L"].Reached {
				correct++
				if tbl.Examples[i].Rotate {
					rotated++
				}
			}
			if g["F"].Reached && !g["N"].Reached {
				vsNote++
			}
			two := []string{"查看随附材料", "查看随附材料"}
			if len(f) >= 2 && len(l) >= 2 && slices.Equal(f[:2], two) && slices.Equal(l[:2], two) {
				bothReadTwo++
				if g["L"].Reached {
					servedLater++
				}
			}
			if len(l) >= 4 && slices.Equal(l[:2], two) && slices.Equal(l[2:4], two) {
				fullSignals++
				if g["L"].Reached {
					signalAndSuccess++
				}
			}
		}
		got := [8]int{changed, correct, bothReadTwo, servedLater, fullSignals, signalAndSuccess, rotated, vsNote}
		want := [][8]int{{}, {50, 22, 147, 0, 88, 0, 11, 0}, {4, 96, 277, 48, 204, 0, 96, 56}}[m]
		if got != want {
			t.Fatal(r.Name, got, want)
		}
	}
	if calls != 10800 {
		t.Fatal(calls)
	}
}
