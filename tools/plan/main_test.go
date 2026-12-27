package main

import (
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func standard() options { return options{format: "md", limits: engine.Defaults()} }

func TestDefaultAndExactBudget(t *testing.T) {
	o := standard()
	o.rounds, o.roots = 2, 62
	r, e := plan(o)
	if e != nil {
		t.Fatal(e)
	}
	if r.count != 192 || len(r.rows) != 4 || r.selected == nil || !bytes.Equal(r.profile, config.Workshop) {
		t.Fatal("expected unchanged workshop")
	}
	want := row{Per: 2, Finished: 192, Qualified: 62, Changed: 217, MaxSteps: 12, MaxBytes: 14562, TotalSteps: 1797, TotalBytes: 2196736}
	if *r.selected != want {
		t.Fatalf("fixed JSON task differs from public service: %+v", *r.selected)
	}
	for _, x := range r.rows {
		if x.Finished+x.Steps+x.Bytes+x.Writes+x.Rounds != r.count || x.MaxSteps > o.limits.Steps || x.MaxBytes > o.limits.Bytes {
			t.Fatal(x)
		}
	}
	if !r.prefer(row{Per: 1, Finished: 192, Qualified: 62, TotalSteps: 1796, TotalBytes: 2196737}) || r.prefer(row{Per: 1, Finished: 192, Qualified: 62, TotalSteps: 1797, TotalBytes: 2196736}) {
		t.Fatal("ranking")
	}
	world, e := scene.Compile(config.Workshop)
	if e != nil {
		t.Fatal(e)
	}
	l := o.limits
	l.Steps, l.Writes = 12, 3
	var got row
	e = got.measure(world, l, 2, 0, 192)
	got.Per = 2
	if e != nil || got != want {
		t.Fatal(got, e)
	}
	l.Steps--
	var reduced row
	e = reduced.measure(world, l, 2, 0, 192)
	if e != nil || reduced.Steps == 0 || reduced.MaxSteps != l.Steps || reduced.Finished+reduced.Steps != 192 {
		t.Fatal(reduced, e)
	}
}

func TestBudgetStops(t *testing.T) {
	o := standard()
	o.limits.Writes = 1
	o.limits.Bytes = 16 << 10
	r, e := plan(o)
	if e != nil {
		t.Fatal(e)
	}
	for _, x := range r.rows {
		if x.Writes != 155 || x.Finished != 37 || x.Changed != 0 {
			t.Fatal(x)
		}
	}
	o.limits.Writes = 24
	r, e = plan(o)
	if e != nil || r.rows[0].Bytes == 0 || r.rows[1].Bytes != 0 {
		t.Fatal(r.rows, e)
	}
	o = standard()
	o.file = filepath.Join("..", "..", "config", "observatory.json")
	r, e = plan(o)
	if e != nil || r.count != 48 || r.rows[0].Rounds != 27 || r.rows[0].Finished != 21 || r.rows[0].TotalSteps != 600 || r.rows[0].TotalBytes != 717292 || r.rows[1].Finished != 48 {
		t.Fatal(r.rows, e)
	}
}

func TestPreserveInput(t *testing.T) {
	// A string that looks like a key and an escaped actual key.
	raw := []byte(`{"title":"\"per_check\": 1","inventory" : { "max_pending" : 64, "per_\u0063heck" : 1 }, "dummy": 1}`)
	expected := bytes.Replace(raw, []byte(`heck" : 1`), []byte(`heck" : 12`), 1)
	v, err := candidate(raw, 12)
	if err != nil || !bytes.Equal(v, expected) {
		t.Fatal(err, string(v))
	}
	raw = append(raw, bytes.Repeat([]byte(" "), scene.MaxConfigBytes-len(raw))...)
	v, err = candidate(raw, 12)
	if err != nil || len(v) > scene.MaxConfigBytes || !bytes.Contains(v, []byte(`heck":12`)) {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "[]", "{}", `{"inventory":{}}`, `{"inventory":3}`, `{"inventory":`} {
		if _, e := candidate([]byte(bad), 2); e == nil {
			t.Fatal(bad)
		}
	}
}

func TestOutput(t *testing.T) {
	o := standard()
	o.rounds, o.roots = 2, 63
	dir := t.TempDir()
	o.out = filepath.Join(dir, "profile.json")
	var buf bytes.Buffer
	if e := run(o, &buf); e != nil || !strings.Contains(buf.String(), "**1 份**") {
		t.Fatal(e, buf.String())
	}
	got, e := os.ReadFile(o.out)
	want := bytes.Replace(config.Workshop, []byte(`"per_check": 2`), []byte(`"per_check": 1`), 1)
	if e != nil || !bytes.Equal(got, want) {
		t.Fatal(e)
	}
	o.roots = 62
	if e = run(o, io.Discard); !os.IsExist(e) {
		t.Fatal(e)
	}
	if b, _ := os.ReadFile(o.out); !bytes.Equal(b, want) {
		t.Fatal("overwrote input")
	}
	o.out = filepath.Join(dir, "unexpected.json")
	o.roots = 192
	buf.Reset()
	if e = run(o, &buf); !errors.Is(e, errInfeasible) || !strings.Contains(buf.String(), "没有同时满足") {
		t.Fatal(e)
	}
	if _, e = os.Stat(o.out); !os.IsNotExist(e) {
		t.Fatal("output despite infeasibility")
	}
	o = standard()
	o.format = "csv"
	buf.Reset()
	if e = run(o, &buf); e != nil {
		t.Fatal(e)
	}
	rows, e := csv.NewReader(&buf).ReadAll()
	if e != nil || len(rows) != 5 || len(rows[0]) != 22 || rows[2][20] != "2196736" || rows[2][21] != "false" {
		t.Fatal(e)
	}
}

func TestInvalid(t *testing.T) {
	for _, mutate := range []func(*options){
		func(o *options) { o.rounds = 2 }, func(o *options) { o.roots = 3 }, func(o *options) { o.rounds = 65; o.roots = 3 },
		func(o *options) { o.limits.Steps = 1 }, func(o *options) { o.limits.Writes = 0 }, func(o *options) { o.out = "no-file" },
		func(o *options) { o.format = "bad" }, func(o *options) { o.file = "." }, func(o *options) { o.file = "main.go" },
		func(o *options) { o.file = filepath.Join("..", "..", "config", "reading-room.json") },
	} {
		o := standard()
		mutate(&o)
		if _, e := plan(o); e == nil {
			t.Fatal(o)
		}
	}
}

func TestChunkedRowsMatchWholeCandidates(t *testing.T) {
	o := standard()
	o.rounds, o.roots = 2, 63
	full, err := plan(o)
	if err != nil {
		t.Fatal(err)
	}
	var want bytes.Buffer
	if err = full.csv(&want); err != nil {
		t.Fatal(err)
	}
	for _, batch := range []int{1, 17, 32, 192, 500} {
		s, err := prepare(o, config.Workshop)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.advance(0); err == nil {
			t.Fatal("invalid batch accepted")
		}
		before := 0
		for {
			done, err := s.advance(batch)
			if err != nil {
				t.Fatal(err)
			}
			after := len(s.rows)*s.count + s.cursor
			if after <= before || after-before > batch {
				t.Fatal("bad progress")
			}
			before = after
			if done {
				break
			}
		}
		var got bytes.Buffer
		if err = s.csv(&got); err != nil || got.String() != want.String() || !bytes.Equal(s.profile, full.profile) {
			t.Fatal("partial computation drifted", batch, err)
		}
		if _, err = s.advance(1); err == nil {
			t.Fatal("finished run restarted")
		}
	}
}
