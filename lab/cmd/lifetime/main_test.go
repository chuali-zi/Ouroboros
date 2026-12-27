package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

func TestObservationWindows(t *testing.T) {
	for _, cfg := range []plan{{5, 2}, {300, 5}} {
		checkpoints := cfg.probes()
		lastRead, lastTime := 0, -1
		idle := 2 * cfg.Period
		hard := 9 * cfg.Period
		for _, p := range checkpoints {
			if p.At <= lastTime {
				t.Fatal("non-monotone checks", p)
			}
			lastTime = p.At
			if p.Action == "after_idle" {
				continue
			}
			if p.Action == "after_absolute" {
				if p.At <= hard || p.At-lastRead >= idle {
					t.Fatal("need the absolute limit before next idle", p, lastRead)
				}
				continue
			}
			if p.At-lastRead >= idle || p.At >= hard {
				t.Fatal("late read", p)
			}
			lastRead = p.At
		}
		if checkpoints[2].At >= idle || checkpoints[3].At <= idle || checkpoints[5].At-checkpoints[3].At >= idle || checkpoints[6].At-checkpoints[3].At <= idle {
			t.Fatal("unbracketed idle expiry")
		}
	}
}

// This validates the published observation without waiting for the wall
// clock. Re-run the command to exercise the expiry paths on a new build.
func TestDefaultRecording(t *testing.T) {
	raw, e := os.ReadFile("../../results/lifetime-v6.json")
	if e != nil {
		t.Fatal(e)
	}
	const recording = "f657d56c56ca87e104da38123a2265458c1de3696a939ba01c2428f94d82787a"
	const binary = "8ff61c3030e4bfa5584bdd0e1bd378b62bd4dcd75bc9759334aaf76b4fcbb0bf"
	var r journal
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != recording || json.Unmarshal(raw, &r) != nil || r.Started.IsZero() || r.ProductSHA256 != binary || r.IdleSeconds != 600 || r.LifetimeSeconds != 2700 {
		t.Fatal("unexpected time profile or binary")
	}
	probes := plan{300, 5}.probes()
	if len(r.Checks) != len(probes) || r.ReadCount != 10 || r.ExpiredResponses != 2 || r.HiddenObjects != 2 {
		t.Fatal("incomplete observations")
	}
	steps := 6
	for i, p := range probes {
		x := r.Checks[i]
		delay := x.ElapsedMS - int64(x.At)*1000
		if x.probe != p || x.Steps != steps || delay < 0 || delay > 2500 {
			t.Fatal("out of window or unexpected count", x)
		}
		switch p.Action {
		case "created", "after_absolute":
		case "after_idle":
			steps += 4
		default:
			steps++
		}
	}
	if steps != 20 {
		t.Fatal("wrong request count")
	}
}
