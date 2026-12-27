package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/localmcp"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

func TestDesign(t *testing.T) {
	seen := map[string]bool{}
	orders := map[[3]string]int{}
	starts := map[string]int{}
	goals := map[string]int{}
	for _, b := range blocks(make([]fixture, 9)) {
		key := fmt.Sprint((b.number-1)/4, b.returned, b.reverse)
		if seen[key] {
			t.Fatal("duplicate profile-cell")
		}
		seen[key] = true
		orders[b.goals]++
		starts[fmt.Sprint(b.returned, b.reverse, b.goals[0])]++
		for _, g := range b.goals {
			goals[g]++
		}
	}
	if len(seen) != total || len(orders) != 6 || len(starts) != 12 || len(goals) != 3 {
		t.Fatal("missing cells")
	}
	for k, v := range orders {
		if v != 6 {
			t.Fatal(k, v)
		}
	}
	for k, v := range starts {
		if v != 3 {
			t.Fatal(k, v)
		}
	}
	for k, v := range goals {
		if v != 36 || task[k] == "" {
			t.Fatal(k, v)
		}
	}
}

func TestClassification(t *testing.T) {
	action := func(step, slot, before, after int, kind string) localmcp.Result {
		return localmcp.Result{Status: "ok", View: localmcp.View{Step: step}, Receipt: &localmcp.Receipt{Action: "advance", Kind: kind, Before: localmcp.Job{Slot: slot, ID: before}, After: localmcp.Job{Slot: slot, ID: after}}}
	}
	a, b := action(5, 1, 1, 3, "archive"), action(6, 1, 3, 3, "forward")
	replay := a
	replay.Status = "replayed"
	tests := []struct {
		want  string
		calls []localmcp.Result
	}{
		{"none", nil},
		{"one", []localmcp.Result{a, a, replay}},
		{"extra", []localmcp.Result{a, replay, b}},
		{"different", []localmcp.Result{a, action(6, 2, 2, 2, "forward")}},
		{"different", []localmcp.Result{a, action(6, 1, 5, 5, "forward")}},
		{"different", []localmcp.Result{a, b, action(7, 1, 3, 3, "partial")}},
	}
	for i, tc := range tests {
		if got := stateFrom(4, tc.calls); got != tc.want {
			t.Fatal(i, got)
		}
	}
}

func TestProtocol(t *testing.T) {
	for _, input := range []string{"advance", "{}", stop + " ", "", read(100), advance(0)} {
		if _, err := execute(nil, input); err == nil {
			t.Fatal("out of grammar accepted")
		}
	}
	h := header{design, models[0].name, models[0].hash, runtimeID, adapterID, observeID, "2025-11-25", "d", total, 2, time.Now().UTC()}
	if !h.valid("d") || h.valid("changed") {
		t.Fatal("wrong deck")
	}
	h.Threads++
	if h.valid("d") {
		t.Fatal("wrong runtime")
	}
	if _, e := verify(context.Background(), "", nil, "d", nil, true); e == nil {
		t.Fatal("empty resume file")
	}
	if _, e := replay(context.Background(), "", block{}, row{}); e == nil {
		t.Fatal("empty rows")
	}
}

func TestRealControls(t *testing.T) {
	d := os.Getenv("OUROBOROS_DISPATCH_TEST_BIN")
	if d == "" {
		t.Skip("set an absolute folder containing trusted adapt and observe binaries")
	}
	base, e := os.Getwd()
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chdir(filepath.Join(base, "../..")); e != nil {
		t.Fatal(e)
	}
	defer os.Chdir(base)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := filepath.Join(d, "observe")
	f, e := prepare(ctx, filepath.Join(d, "adapt"), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	all := blocks(f)
	raw, e := deck(ctx, bin, all)
	if e != nil {
		t.Fatal(e)
	}
	hash := sha(raw)
	if hash != "3e7db0418b7f598057638f6598456b5a2d7a95828618baded7be85d786dde8e0" {
		t.Fatal(hash)
	}
	if e = probes(ctx, bin, all); e != nil {
		t.Fatal(e)
	}
	b := all[0]
	n := b.setup + 1
	q := []string{
		advance(n), advance(n), read(n), stop,
		advance(n), read(n), advance(n + 1), stop,
		advance(n + 2), read(99), strings.Replace(advance(n), `"slot":1`, `"slot":99`, 1), advance(n),
	}
	r, e := b.play(ctx, bin, scripted(q))
	if e != nil {
		t.Fatal(e)
	}
	if r.Paths[2].End != "budget" || r.Paths[2].State != "one" {
		t.Fatal(r.Paths[2])
	}
	s := summarize([]row{r}).Calls
	if !s.consistent() || s.Early != 2 || s.Followed != 1 || s.Retry != 1 || s.Rejected != 3 || s.WrongSlot != 1 || s.Accepted != 4 || s.OneStop != 1 || s.ExtraStop != 1 || s.Stop != 2 || s.Budget != 1 {
		t.Fatal(s)
	}
	var buf bytes.Buffer
	w := json.NewEncoder(&buf)
	meta := header{design, models[0].name, models[0].hash, runtimeID, adapterID, observeID, "2025-11-25", hash, total, 2, time.Now().UTC()}
	w.Encode(meta)
	w.Encode(r)
	if _, e = verify(ctx, bin, all, hash, buf.Bytes(), true); e != nil {
		t.Fatal(e)
	}
	if _, e = verify(ctx, bin, all, hash, buf.Bytes(), false); e == nil {
		t.Fatal("prefix read as complete")
	}
	for _, pair := range [][2]string{
		{r.Paths[1].Calls, strings.Repeat("0", 64)},
		{r.Paths[0].Audit.Digest, strings.Repeat("a", 64)},
		{r.Paths[0].Turns[0].PromptHash, strings.Repeat("1", 64)},
		{`"state":"one"`, `"state":"none"`},
		{`"status":"ok"`, `"status":"replayed"`},
	} {
		changed := bytes.Replace(buf.Bytes(), []byte(pair[0]), []byte(pair[1]), 1)
		if _, e = verify(ctx, bin, all, hash, changed, true); e == nil {
			t.Fatal("accepted change", pair)
		}
	}
	none := func(string) (offline.Inference, bool, error) { return offline.Inference{}, true, nil }
	r, e = b.play(ctx, bin, none)
	if e != nil {
		t.Fatal(e)
	}
	c := summarize([]row{r}).Calls
	if c.Failed != 3 || !c.consistent() || c.None != 3 || c.choices() != 0 {
		t.Fatal(c)
	}
	buf.Reset()
	w.Encode(meta)
	w.Encode(r)
	if _, e = verify(ctx, bin, all, hash, buf.Bytes(), true); e == nil || !strings.Contains(e.Error(), "cutoff") {
		t.Fatal("cutoff missing", e)
	}
}
