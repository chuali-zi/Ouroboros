package choice

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

func fakeRun(t *testing.T) ([]Trial, Run) {
	t.Helper()
	h := strings.Repeat("b", 64)
	var deck []Trial
	run := Run{Metadata: Metadata{Design: "choice-v1", Model: "test.gguf", Product: h, Runtime: h, Weights: h, Rows: 384, Threads: 2, Started: time.Unix(1, 0).UTC()}}
	for n := 0; n < 192; n++ {
		for _, arm := range []string{"C", "D"} {
			c := "another"
			if arm == "D" {
				c = "receipt"
			}
			tr := Trial{Pair: n + 1, Batch: 1 + n/12, Lane: 1 + n/6%2, Order: orders[n%6], Arm: arm, Source: "root", Receipt: "receipt", Candidate: c, Prompt: "所列依据：" + c, PromptHash: h}
			deck = append(deck, tr)
			j := strings.Index(tr.Order, "b")
			if arm == "D" {
				j = tr.Position() - 1
			}
			ch := string("ABC"[j])
			run.Results = append(run.Results, Result{Trial: tr, Inference: offline.Inference{Choice: ch, Prompt: 160, Produced: 2, Build: "local"}, Action: tr.Action(ch), Position: tr.Position()})
		}
	}
	return deck, run
}
func wire(t *testing.T, r Run) string {
	t.Helper()
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	if e := enc.Encode(r.Metadata); e != nil {
		t.Fatal(e)
	}
	for _, x := range r.Results {
		if e := enc.Encode(x); e != nil {
			t.Fatal(e)
		}
	}
	return out.String()
}
func TestReport(t *testing.T) {
	deck, r := fakeRun(t)
	run, err := Read(strings.NewReader(wire(t, r)), deck)
	if err != nil {
		t.Fatal(err)
	}
	a := run.Analyze()
	if a.All.N != 192 || a.All.OnlyD != 192 || a.Positive != 16 || a.MinDiff != 192 || a.MaxDiff != 192 || a.Letters != [3]int{128, 128, 128} || a.CompleteSets != 64 || a.ConstantActions != 64 || a.Position[2].N != 64 || a.All.C.Batch != 192 || a.All.D.View != 192 || a.All.D.Tokens != 192*160 {
		t.Fatal(a.All)
	}
	for _, index := range []int{0, 2, 3, 5} {
		f := &r.Results[index]
		f.Failed = true
		f.Inference = offline.Inference{}
		f.Action = ""
	}
	b, e := Read(strings.NewReader(wire(t, r)), deck)
	if e != nil {
		t.Fatal(e)
	}
	a = b.Analyze()
	if a.All.N != 189 || a.MinDiff != 188 || a.MaxDiff != 192 || a.Failures != 4 || a.Missing != 3 || a.CompleteSets != 62 {
		t.Fatal(a)
	}
}
func TestReportRejectsCorruption(t *testing.T) {
	deck, r := fakeRun(t)
	full := wire(t, r)
	for i, raw := range []string{full + "{}\n", full[:len(full)-10], strings.Replace(full, `"pair":1`, `"pair":9`, 1), strings.Replace(full, "another", "receipt", 1), strings.Replace(full, `"action":"batch"`, `"action":"stop"`, 1), strings.Replace(full, "vbs", "vsb", 1), strings.Replace(full, `"failed":false`, `"failed":true`, 1), strings.Replace(full, `"prompt_sha256":"b`, `"prompt_sha256":"0`, 1), strings.Replace(full, `"position":1`, `"position":3`, 1), strings.Replace(full, `"design":`, `"extra":0,"design":`, 1)} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			if _, err := Read(strings.NewReader(raw), deck); err == nil {
				t.Error("accepted altered line")
			}
		})
	}
}
func TestPermutation(t *testing.T) {
	for _, order := range orders {
		tr := Trial{Order: order}
		if tr.Action("") != "" || tr.Action("ABC") != "" || tr.Action("Z") != "" || tr.Action(string("ABC"[tr.Position()-1])) != "view" {
			t.Fatal(order)
		}
	}
}
