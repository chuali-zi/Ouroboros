package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestRebuiltDeck(t *testing.T) {
	qs, err := prompts()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	counts := [3]int{}
	menus := map[string]int{}
	for _, q := range qs {
		if seen[q.Body] {
			t.Fatal("duplicate prompt")
		}
		seen[q.Body] = true
		menus[q.Menu]++
		counts[strings.Index(q.Menu, q.Target)]++
	}
	if len(menus) != 60 || counts != [3]int{140, 140, 140} {
		t.Fatal(len(menus), counts)
	}
	for k, n := range menus {
		if n != 7 {
			t.Fatal(k, n)
		}
	}
	// The transport question uses MTX to keep B and X fixed. Matching
	// the permutation number would instead give TMX.
	for _, pair := range [][2]int{{3, 45}, {4, 185}} {
		left, right := qs[pair[0]-1], qs[pair[1]-1]
		if left.Target != right.Target || left.Menu != "PTX" || right.Menu[2] != 'X' ||
			!strings.Contains(right.Menu, "M") ||
			strings.Split(left.Body, "\n")[1] != strings.Split(right.Body, "\n")[1] ||
			strings.Index(left.Menu, left.Target) != strings.Index(right.Menu, right.Target) {
			t.Fatal("unexpected primary pairing", pair)
		}
	}
}

func TestLogValidation(t *testing.T) {
	qs, err := prompts()
	if err != nil {
		t.Fatal(err)
	}
	s := sources[0]
	h := header{"contextfit-v1", s.file + ".gguf", s.weights, runtimeHash, adapterHash, deckHash, count, 2, time.Unix(1, 0).UTC()}
	var hashes []string
	var raw bytes.Buffer
	writer := json.NewEncoder(&raw)
	if err := writer.Encode(h); err != nil {
		t.Fatal(err)
	}
	for i, q := range qs {
		digest := sha([]byte(q.Body))
		hashes = append(hashes, digest)
		line := answer{ID: i + 1, SHA: digest, Failed: i < 2}
		if !line.Failed {
			line.Choice = "A"
			line.Prompt = 117
			line.Produced = 2
			line.Build = "b13718-5595b906d"
		}
		if err := writer.Encode(line); err != nil {
			t.Fatal(err)
		}
	}
	got, err := decodeLog(raw.Bytes(), s, hashes)
	if err != nil || len(got) != 420 || got[0] != (decision{}) || got[2] != (decision{"A", 117, 2}) {
		t.Fatal("expected two failures followed by valid replies", err)
	}
	if _, err := decodeLog(raw.Bytes(), sources[1], hashes); err == nil {
		t.Fatal("wrong model")
	}
	if _, err := decodeLog(raw.Bytes()[:raw.Len()-1], s, hashes); err == nil {
		t.Fatal("truncated log")
	}
	if _, err := decodeLog(raw.Bytes(), s, hashes[1:]); err == nil {
		t.Fatal("short deck")
	}
	replace := func(before, after string) {
		t.Helper()
		b := bytes.Replace(raw.Bytes(), []byte(before), []byte(after), 1)
		if bytes.Equal(b, raw.Bytes()) {
			t.Fatal("not found", before)
		}
		if _, err := decodeLog(b, s, hashes); err == nil {
			t.Fatal("accepted", before, after)
		}
	}
	replace("contextfit-v1", "other")
	replace(s.weights, adapterHash)
	replace(hashes[0], hashes[1])
	replace("\"id\":2,", "\"id\":1,")
	replace("\"choice\":\"A\"", "\"choice\":\"B\",\"choice\":\"A\"")
	replace("\"choice\":\"A\"", "\"choice\":\"Z\"")
	replace("\"choice\":\"\"", "\"choice\":\"A\"")
	replace("\"prompt_tokens\":117", "\"prompt_tokens\":2048")
	replace("\"completion_tokens\":2", "\"completion_tokens\":6")
	replace("\"runtime_build\":\"b13718-5595b906d\"", "\"runtime_build\":\"unknown\"")
	third, _ := json.Marshal(answer{ID: 3, SHA: hashes[2], Failed: true})
	replace(strings.Split(raw.String(), "\n")[3], string(third))
}

func TestReadLimitAndDigest(t *testing.T) {
	for _, length := range []int{1, 1 << 20, (1 << 20) + 1} {
		raw := bytes.Repeat([]byte("a"), length)
		f := fstest.MapFS{"result": &fstest.MapFile{Data: raw}}
		_, err := verified(f, "result", sha(raw))
		if (err == nil) != (length <= 1<<20) {
			t.Fatal(length, err)
		}
		if _, err := verified(f, "result", sha(nil)); err == nil {
			t.Fatal("wrong digest")
		}
	}
}

func TestRender(t *testing.T) {
	hostile := "</script><script>1</script>"
	d := dataset{Report: hostile}
	b, err := render(d)
	if err != nil || bytes.Contains(b, []byte(hostile)) {
		t.Fatal("unexpected interpolation", err)
	}
	for _, part := range [][]byte{hashSource(js), hashSource(css), []byte("connect-src 'none'"), []byte("default-src 'none'")} {
		if !bytes.Contains(b, part) {
			t.Fatal("missing offline policy", string(part))
		}
	}
	if bytes.Contains(b, []byte("@DATA@")) || bytes.Contains(b, []byte("https://")) {
		t.Fatal("unexpected template token or external reference")
	}
}

func TestOutput(t *testing.T) {
	target := filepath.Join(t.TempDir(), "sample.html")
	if err := save(target, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := save(target, []byte("second")); !os.IsExist(err) {
		t.Fatal("existing file was not protected", err)
	}
	src, err := os.ReadFile(target)
	if err != nil || string(src) != "first" {
		t.Fatal("changed output", err)
	}
	for _, args := range [][]string{nil, {"-check", "-out", target}, {"-check", "extra"}, {"-out", ""}} {
		if err := run(fstest.MapFS{}, args, io.Discard); err == nil || !strings.Contains(err.Error(), "choose") {
			t.Fatal(args, err)
		}
	}
}

func TestRecordedAnswers(t *testing.T) {
	files := os.DirFS("../..")
	d, err := load(files)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Models) != 3 || len(d.Questions) != 420 || len(d.Hashes) != 420 {
		t.Fatal("incomplete study")
	}
	for i, m := range d.Models {
		if len(m.Choices) != 420 || m.SHA != sources[i].recording {
			t.Fatal("incomplete model", m.Name)
		}
	}
	want, err := render(d)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(files, []string{"-check"}, &out); err != nil || out.String() != sha(want)+"  context.html\n" {
		t.Fatal("offline check", out.String(), err)
	}
	path := filepath.Join(t.TempDir(), "review.html")
	out.Reset()
	if err := run(files, []string{"-out", path}, &out); err != nil || out.String() != sha(want)+"  "+path+"\n" {
		t.Fatal("offline export", out.String(), err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("different output", err)
	}
	if err := run(fstest.MapFS{}, []string{"-check"}, io.Discard); err == nil {
		t.Fatal("missing source materials")
	}
}
