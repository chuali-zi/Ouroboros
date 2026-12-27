package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"
)

// Verify even the branches never selected by any model. Reconstruct the
// full candidate deck in its frozen allocation order and check its digest.
func TestCandidateQuestions(t *testing.T) {
	for _, name := range studies {
		t.Run(name, func(t *testing.T) {
			all, e := examples(name)
			if e != nil {
				t.Fatal(e)
			}
			h := sha256.New()
			digest := func(q question) string { return sha([]byte(q.text())) }
			n := 0
			switch name {
			case "workflow":
				for i, x := range all {
					for side := range 2 {
						shown := (i+1)%2 == side
						arm := "R"
						if shown {
							arm = "P"
						}
						for k := 0; k <= ((x.Gap + 1) / 2); k++ {
							fmt.Fprintf(h, "%d %d %s %t %d %s\n", i+1, x.Root, x.Order, shown, k, digest(x.workflow(arm, k)))
							n++
						}
					}
				}
			case "feedback":
				for i, x := range all {
					for side := range 2 {
						update := (x.Root-1+i%6)%2 == side
						arm := "H"
						if update {
							arm = "U"
						}
						for k := range 2 {
							fmt.Fprintf(h, "%d %d %s %s %t %d %s\n", i+1, x.Root, x.Order, x.Second, update, k, digest(x.feedback(arm, k)))
							n++
						}
					}
				}
			case "chain":
				for i, x := range all {
					for side := range 2 {
						per := 1 + 2*((i+side)%2)
						arm := fmt.Sprintf("M%d", per)
						for k := range 6 {
							fmt.Fprintf(h, "%d %d %s %s %t %d %d %s\n", i+1, x.Root, x.Order, x.Second, x.Rotate, per, k+1, digest(x.chain(arm, k)))
							n++
						}
					}
				}
			case "routing":
				for i := range len(all) / 2 {
					a := i/6 + i%6
					for j := range 2 {
						r := (a + j) % 2
						id := i*2 + r
						x := all[id]
						for _, side := range permutation("NFL", (a+3*r)%6) {
							arm := string(side)
							for k := range 6 {
								menu := digest(x.routing(arm, k, false))
								save := ""
								if k != 0 {
									save = digest(x.routing(arm, k, true))
									n++
								}
								fmt.Fprintf(h, "%d %d %s %s %t %s %d %s %s\n", id+1, x.Form, x.Order, x.Second, x.Rotate, arm, k, menu, save)
								n++
							}
						}
					}
				}
			}
			d := fmt.Sprintf("%x", h.Sum(nil))
			want, e := os.ReadFile("../../fixtures/" + name + "-v1.txt")
			if e != nil || !strings.Contains(string(want), d) {
				t.Fatalf("%d questions, unexpected digest %s (%v)", n, d, e)
			}
			t.Log(n, d)
		})
	}
}
