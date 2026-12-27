package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func TestControlledCatalog(t *testing.T) {
	scenes, qs, err := prepare()
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range scenes {
		if len(s.Stages) < 3 || s.History[1].Total != s.History[0].Total+1 || s.History[0].Job != s.History[1].Job {
			t.Fatal("incorrect carry", s.Label)
		}
		for _, h := range s.History {
			if h.Added < 1 || h.Added > h.Total || (h.Added == h.Total) != (h.Kind == "forward") || len(h.Hashes) != 7 {
				t.Fatal("incorrect check", s.Label)
			}
			for _, sequence := range []string{"", "D", "S", "R", "RD", "RS", "RR"} {
				digest, e := hex.DecodeString(h.Hashes[sequence])
				if e != nil || len(digest) != 32 {
					t.Fatal("missing or invalid trace", s.Label, sequence)
				}
			}
		}
		for _, questions := range qs[12*i : 12*i+12] {
			for k, q := range questions {
				if !strings.Contains(q.Body, s.Station) || strings.Contains(q.Body, "刚查看") != (k >= 3) ||
					strings.Contains(q.Body, "摘要未显示") != (k == 0 || k == 3 || k == 4) {
					t.Fatal("incorrect question", s.Label, k)
				}
			}
		}
	}
}

func TestProjection(t *testing.T) {
	scenes, deck, e := prepare()
	if e != nil {
		t.Fatal(e)
	}
	s, q := scenes[0], deck[0]
	answerFor := func(k int, letter, action string) answer {
		return answer{q[k].Hash, letter, 100, 1, "b13718-5595b906d", false, false, action}
	}
	fixture := func() row {
		first := answerFor(0, "A", "R")
		reuse := first
		reuse.Shared = true
		return row{1, s.Profile, false, "RDS", [4]path{
			{false, false, 5, []answer{first, answerFor(3, "C", "S")}, s.History[0].Hashes["RS"]},
			{false, true, 7, []answer{reuse, answerFor(4, "B", "D")}, s.History[1].Hashes["RD"]},
			{true, false, 5, []answer{answerFor(1, "C", "S")}, s.History[0].Hashes["S"]},
			{true, true, 7, []answer{answerFor(2, "A", "R"), answerFor(6, "A", "R")}, s.History[1].Hashes["RR"]},
		}}
	}
	out, n, e := project(0, fixture(), s, q)
	if e != nil || n != 0 || !out[1].Turns[0].Shared || out[3].Index != 4 || out[3].Turns[1].Card != 6 {
		t.Fatal(out, n, e)
	}
	invalid := []func(*row){
		func(r *row) { r.Reverse = true },
		func(r *row) { r.Menu = "SDR" },
		func(r *row) { r.Paths[0], r.Paths[1] = r.Paths[1], r.Paths[0] },
		func(r *row) { r.Paths[0].Turns = nil },
		func(r *row) { r.Paths[1].Setup-- },
		func(r *row) { r.Paths[1].Turns[0].Shared = false },
		func(r *row) { r.Paths[1].Turns[0].Input++ },
		func(r *row) { r.Paths[1].Turns[1].Hash = q[3].Hash },
		func(r *row) { r.Paths[1].Turns[1].Output = 6 },
		func(r *row) { r.Paths[1].Turns[1].Action = "S" },
		func(r *row) { r.Paths[2].Turns[0].Letter = "</script>" },
		func(r *row) { r.Paths[2].Turns[0].Failed = true },
		func(r *row) { r.Paths[2].Turns[0].Build = "other" },
		func(r *row) { r.Paths[2].Turns[0].Input = 2048 },
		func(r *row) { r.Paths[2].Turns = append(r.Paths[2].Turns, r.Paths[2].Turns[0]) },
		func(r *row) { r.Paths[3].Turns = r.Paths[3].Turns[:1] },
		func(r *row) { r.Paths[3].Trace = s.History[0].Hashes["RR"] },
	}
	for i, change := range invalid {
		r := fixture()
		change(&r)
		if _, _, e := project(0, r, s, q); e == nil {
			t.Fatal("accepted mutation", i)
		}
	}
	r := fixture()
	for i := 0; i < 2; i++ {
		r.Paths[i].Turns = []answer{{Hash: q[0].Hash, Failed: true, Shared: i == 1}}
		r.Paths[i].Trace = s.History[i].Hashes[""]
	}
	r.Paths[3].Turns[1] = answer{Hash: q[6].Hash, Failed: true}
	r.Paths[3].Trace = s.History[1].Hashes["R"]
	if _, n, e := project(0, r, s, q); e != nil || n != 2 {
		t.Fatal("shared failure counted twice", n, e)
	}
}

func TestCanonicalAndSize(t *testing.T) {
	var r row
	line, e := json.Marshal(r)
	if e != nil || !canonical(line, &r) {
		t.Fatal(e)
	}
	for _, bad := range []string{`"block":1,"block":0`, `"unknown":0,"block":0`} {
		if canonical(bytes.Replace(line, []byte(`"block":0`), []byte(bad), 1), &r) {
			t.Fatal(bad)
		}
	}
	for _, size := range []int{1, 2 << 20, 2<<20 + 1} {
		b := bytes.Repeat([]byte("a"), size)
		files := fstest.MapFS{"result": &fstest.MapFile{Data: b}}
		if _, e := pinned(files, "result", sha(b)); (e == nil) != (size <= 2<<20) {
			t.Fatal(size, e)
		}
		if _, e := pinned(files, "result", sha(nil)); e == nil {
			t.Fatal("wrong digest")
		}
	}
}

func TestPageBoundary(t *testing.T) {
	content := "</script><script>1</script>&"
	b, e := render(dataset{Report: content})
	if e != nil || bytes.Contains(b, []byte(content)) {
		t.Fatal("unsafe interpolation", e)
	}
	for _, part := range [][]byte{hashSource(css), hashSource(js), []byte("default-src 'none'"), []byte("connect-src 'none'")} {
		if !bytes.Contains(b, part) {
			t.Fatal("missing offline policy", string(part))
		}
	}
	for _, part := range []string{"@DATA@", "http://", "https://", "innerHTML", "localStorage", "fetch(", "eval("} {
		if bytes.Contains(b, []byte(part)) {
			t.Fatal("unexpected page content", part)
		}
	}
	path := filepath.Join(t.TempDir(), "output.html")
	if e := save(path, []byte("first")); e != nil {
		t.Fatal(e)
	}
	if e := save(path, []byte("second")); !os.IsExist(e) {
		t.Fatal("overwrote output", e)
	}
	if got, e := os.ReadFile(path); e != nil || string(got) != "first" {
		t.Fatal(e)
	}
	for _, args := range [][]string{nil, {"-check", "-out", path}, {"-check", "extra"}, {"-out", ""}} {
		if e := run(fstest.MapFS{}, args, io.Discard); e == nil || !strings.Contains(e.Error(), "choose") {
			t.Fatal(args, e)
		}
	}
	if e := run(fstest.MapFS{}, []string{"-check"}, io.Discard); e == nil {
		t.Fatal("missing sources")
	}
}

func TestRecordedAnswers(t *testing.T) {
	files := os.DirFS("../..")
	d, e := load(files)
	if e != nil {
		t.Fatal(e)
	}
	if len(d.Models) != len(sources) {
		t.Fatal("missing models")
	}
	page, e := render(d)
	if e != nil {
		t.Fatal(e)
	}
	for i, m := range d.Models {
		if len(m.Rows) != blocks || m.SHA != sources[i].recording || !bytes.Contains(page, []byte(m.SHA)) {
			t.Fatal("incomplete projection", m.Name)
		}
		reused := 0
		for _, visits := range m.Rows {
			for _, v := range visits {
				if v.Turns[0].Shared {
					reused++
				}
			}
		}
		if reused != blocks {
			t.Fatal("incorrect reuse count", m.Name, reused)
		}
	}
	var printed bytes.Buffer
	if e := run(files, []string{"-check"}, &printed); e != nil || printed.String() != sha(page)+"  handover.html\n" {
		t.Fatal("check", e)
	}
	target := filepath.Join(t.TempDir(), "review.html")
	if e := run(files, []string{"-out", target}, io.Discard); e != nil {
		t.Fatal(e)
	}
	if output, e := os.ReadFile(target); e != nil || !bytes.Equal(output, page) {
		t.Fatal("export differs", e)
	}
}

func TestLogBoundaries(t *testing.T) {
	d, e := load(os.DirFS("../.."))
	if e != nil {
		t.Fatal(e)
	}
	log, e := os.ReadFile(filepath.Join("../..", d.Models[0].File))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = decodeLog(log, sources[1], &d); e == nil {
		t.Fatal("wrong model")
	}
	if _, e = decodeLog(log[:len(log)-1], sources[0], &d); e == nil {
		t.Fatal("truncated")
	}
	lines := bytes.Split(log, []byte("\n"))
	for i := 1; i <= 3; i++ {
		var r row
		if !canonical(lines[i], &r) {
			t.Fatal("invalid fixture")
		}
		for j, p := range r.Paths {
			if !p.Direct {
				continue
			}
			p.Turns = []answer{{Hash: p.Turns[0].Hash, Failed: true}}
			p.Trace = d.Scenes[0].History[bit(p.Prior)].Hashes[""]
			r.Paths[j] = p
			break
		}
		lines[i], e = json.Marshal(r)
		if e != nil {
			t.Fatal(e)
		}
	}
	if _, e = decodeLog(bytes.Join(lines, []byte("\n")), sources[0], &d); e == nil || !strings.Contains(e.Error(), "cutoff") {
		t.Fatal("missed failure cutoff", e)
	}
}
