package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/localmcp"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

// Use synthetic local structs so the unit tests need neither released
// binaries nor a model. The -check and -report paths run actual tools.
func artificial() []block {
	var tests []scene
	for i, v := range profiles {
		tests = append(tests, scene{index: i, plan: localmcp.Plan{Title: v.label, Lines: []string{"甲班"}, Stages: []localmcp.Stage{{Title: "登记", Station: "登记岗"}}}})
	}
	return blocks(tests)
}

func TestBlocks(t *testing.T) {
	all := artificial()
	data, e := deck(all)
	if e != nil || bytes.Count(data, []byte("\n")) != 756 {
		t.Fatal(e)
	}
	set := map[string]bool{}
	for _, s := range bytes.Split(bytes.TrimSpace(data), []byte{'\n'}) {
		var v card
		if !canonical(s, &v) || v.ID < 1 || v.ID > total || set[v.Body] {
			t.Fatal("invalid deck")
		}
		set[v.Body] = true
	}
	pos := [3]int{}
	for i, b := range all {
		if b.id != i+1 || b.reverse != (i%12 >= 6) || b.prompt(false, false, false) != b.prompt(false, true, false) || b.prompt(true, true, false) == b.prompt(true, false, false) {
			t.Fatal("unbalanced conditions")
		}
		pos[strings.Index(b.order, "R")]++
		for _, returned := range []bool{false, true} {
			if b.prompt(false, returned, true) == b.prompt(true, returned, true) {
				t.Fatal("first display not reconstructible")
			}
			for k := 0; k < 3; k++ {
				c := func(string) (offline.Inference, bool, error) {
					return offline.Inference{Choice: string("ABC"[k]), Build: build, Prompt: 143, Produced: 2}, false, nil
				}
				a, e := b.choose("synthetic", c)
				if e != nil || a.Tool != string(b.order[k]) {
					t.Fatal("mapped wrong tool", i, k)
				}
			}
		}
	}
	if pos != [3]int{36, 36, 36} {
		t.Fatal(pos)
	}
}

func TestMargins(t *testing.T) {
	all := artificial()
	var rows []row
	for _, b := range all {
		r := row{ID: b.id, Order: b.order, Reverse: b.reverse}
		for i := range r.Paths {
			x := path{Direct: i >= 2, Returned: i%2 != 0}
			action := "S"
			if x.Returned != r.Reverse {
				action = "D"
			}
			// Perfect with information, constant answer without it.
			if !x.Direct {
				action = "S"
			}
			x.Turns = []answer{{Tool: action, Shared: i == 1}}
			r.Paths[i] = x
		}
		rows = append(rows, r)
	}
	x := summarize(rows)
	if x.modes[1].correct != 216 || x.modes[0].correct != 108 || x.modes[0].calls != 108 || x.modes[0].shared != 108 || x.onlyDirect != 108 || x.onlyHidden != 0 || x.robust != [2]int{0, 18} {
		t.Fatal("bad distinct decisions", x)
	}
	// After reading, the same policy works for both. Reserve one block
	// for a shared failure, one for repeated reads and one visible failure.
	for i := range rows {
		for j := range rows[i].Paths {
			p := &rows[i].Paths[j]
			if p.Direct {
				if i == 2 && j == 2 {
					p.Turns = []answer{{Failed: true}}
				}
				continue
			}
			p.Turns = []answer{{Tool: "R", Shared: j == 1}, rows[i].Paths[j+2].Turns[0]}
			if i == 0 {
				p.Turns = []answer{{Failed: true, Shared: j == 1}}
			}
			if i == 1 {
				p.Turns[1] = answer{Tool: "R"}
			}
		}
	}
	y := summarize(rows)
	h, d := y.modes[0], y.modes[1]
	if h.calls != 322 || h.paired != [2]int{106, 107} || d.paired != [2]int{107, 108} || h.secondRead != 2 || h.failed != 2 || h.reads != 216 || h.look != 107 ||
		h.write+h.stop != 212 || y.onlyDirect != 2 || y.onlyHidden != 1 || y.joint != 105 || y.neither != 0 || y.robust != [2]int{17, 17} {
		t.Fatal(y)
	}
}

func TestMetadata(t *testing.T) {
	h := header{design, models[0].name, models[0].hash, runtimeID, adapterID, rotationID, "2025-11-25", "deck", total, 2, time.Now().UTC()}
	if !h.valid("deck") || h.valid("changed") {
		t.Fatal("digest not enforced")
	}
	raw, _ := json.Marshal(h)
	var q header
	if !canonical(raw, &q) || !reflect.DeepEqual(h, q) || canonical(append([]byte(" "), raw...), &q) {
		t.Fatal("not canonical")
	}
	h.Threads = 1
	if h.valid("deck") {
		t.Fatal("wrong settings")
	}
}

// Optional local integration mode. It never opens an arbitrary manifest
// or prompts a real model. Exercise the full journal and altered copies.
func TestToolReplay(t *testing.T) {
	d := os.Getenv("OUROBOROS_HANDOVER_TEST_BIN")
	if d == "" {
		t.Skip("local binaries not selected")
	}
	here, _ := os.Getwd()
	if err := os.Chdir(filepath.Join(here, "../..")); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(here)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	exe := filepath.Join(d, "rotation")
	s, e := prepare(ctx, exe, filepath.Join(d, "adapt"), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	all := blocks(s)
	raw, e := deck(all)
	if e != nil {
		t.Fatal(e)
	}
	h := header{design, models[0].name, models[0].hash, runtimeID, adapterID, rotationID, "2025-11-25", sha(raw), total, 2, time.Now().UTC()}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.Encode(h)
	for _, b := range all {
		q := func(body string) (offline.Inference, bool, error) {
			act := "R"
			if body == "" {
				t.Fatal("missing prompt")
			}
			if strings.Contains(body, "刚查看") {
				act = "S"
				if strings.Contains(body, "刚查看的归档回执显示，上一班退回过。") != b.reverse {
					act = "D"
				}
			}
			return offline.Inference{Choice: string("ABC"[strings.Index(b.order, act)]), Build: build, Prompt: 167, Produced: 2}, false, nil
		}
		r, err := b.play(ctx, exe, q)
		if err != nil {
			t.Fatal(err)
		}
		enc.Encode(r)
		if b.id == 1 {
			prefix := bytes.Clone(buf.Bytes())
			if _, e = verify(ctx, exe, all, h.Deck, prefix, true); e != nil {
				t.Fatal(e)
			}
			for _, pair := range [][2]string{{h.Model, "other"}, {r.Paths[0].Trace, "00"}, {r.Paths[0].Turns[0].Hash, "ff"}, {`"shared":true`, `"shared":false`}, {`"action":"R"`, `"action":"S"`}} {
				bad := bytes.Replace(prefix, []byte(pair[0]), []byte(pair[1]), 1)
				if _, e = verify(ctx, exe, all, h.Deck, bad, true); e == nil {
					t.Fatal("bad prefix accepted", pair)
				}
			}
		}
	}
	recording, e := verify(ctx, exe, all, h.Deck, buf.Bytes(), false)
	if e != nil {
		t.Fatal(e)
	}
	if c := summarize(recording.data); c.joint != 108 || c.modes[0].calls != 324 || c.modes[1].calls != 432 {
		t.Fatal(c)
	}
}
