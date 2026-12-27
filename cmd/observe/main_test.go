package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/watch"
)

func pair(t testing.TB, which int) (string, []string) {
	t.Helper()
	src, e := os.ReadFile("../../examples/adapt/mine-branches.csv")
	if e != nil {
		t.Fatal(e)
	}
	plans, e := adapt.AnalyzeAll(src, "auto")
	if e != nil {
		t.Fatal(e)
	}
	c, e := adapt.Assemble(plans, 1)
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	s := filepath.Join(dir, "sensitive-local-scenario")
	r := filepath.Join(dir, "sensitive-local-report")
	for path, blob := range map[string][]byte{s: c.Profiles[which], r: c.Reviews[which]} {
		if e := os.WriteFile(path, blob, 0600); e != nil {
			t.Fatal(e)
		}
	}
	return dir, []string{"-scenario", s, "-review", r}
}

const initialize = `{"jsonrpc":"2.0","id":"private-call","method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"SENSITIVE-RUN","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
`

func trial() string {
	var b strings.Builder
	b.WriteString(initialize)
	id := 1
	send := func(tool, args string) {
		id++
		fmt.Fprintf(&b, `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"handover_%s","arguments":%s}}`+"\n", id, tool, args)
	}
	send("plan", "{}")
	for n, action := range []string{"advance", "return", "advance", "advance", "advance", "advance"} {
		send("decide", fmt.Sprintf(`{"step":%d,"slot":1,"action":%q}`, n+1, action))
	}
	send("decide", `{"step":6,"slot":1,"action":"advance"}`)
	send("receipt", `{"step":6}`)
	send("receipt", `{"step":6}`)
	send("decide", `{"step":7,"slot":2,"action":"advance"}`)
	send("decide", `{"step":8,"slot":1,"action":"advance"}`)
	send("stop", "{}")
	send("decide", `{"step":9,"slot":1,"action":"advance"}`)
	return b.String()
}

func TestObserveRoundTrip(t *testing.T) {
	dir, args := pair(t, 0)
	_, wrong := pair(t, 1)
	var buf bytes.Buffer
	for i := 0; i < 2; i++ {
		if e := run(append(args, "-mcp", "-dir", dir), strings.NewReader(trial()), &buf); e != nil {
			t.Fatal(e)
		}
		if bytes.Count(buf.Bytes(), []byte("\n")) != 15 || !strings.Contains(buf.String(), "private-call") {
			t.Fatal("unexpected protocol output")
		}
		buf.Reset()
	}
	dirs, e := filepath.Glob(filepath.Join(dir, "session-*"))
	if e != nil || len(dirs) != 2 {
		t.Fatal("new directory per session", e)
	}
	for _, d := range dirs {
		log, html := filepath.Join(d, "events.jsonl"), filepath.Join(d, "report.html")
		for _, path := range []string{d, log, html} {
			st, e := os.Stat(path)
			if e != nil || (runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0) {
				t.Fatal("private modes", e)
			}
		}
		raw, e := os.ReadFile(log)
		if e != nil || len(raw) > watch.MaxBytes {
			t.Fatal("missing or oversized trace", e)
		}
		page, e := os.ReadFile(html)
		if e != nil || len(page) < 512 {
			t.Fatal("missing HTML", e)
		}
		for _, bad := range []string{"sensitive-local-", "private-call", "SENSITIVE-RUN", "排水泵组", "矿区设备巡检台"} {
			if bytes.Contains(raw, []byte(bad)) || bytes.Contains(page, []byte(bad)) {
				t.Fatal("exposed input or label")
			}
		}
		if e = run(append(args, "-replay", log, "-html"), strings.NewReader(""), &buf); e != nil || !bytes.Equal(buf.Bytes(), page) {
			t.Fatal("different reconstructed report", e)
		}
		buf.Reset()
		if e = run(append(args, "-replay", log), strings.NewReader(""), &buf); e != nil {
			t.Fatal(e)
		}
		var r watch.Report
		if e = json.Unmarshal(buf.Bytes(), &r); e != nil {
			t.Fatal(e)
		}
		want := watch.Summary{Phase: "stopped", Plans: 1, Decisions: 8, Checked: 14, Returns: 1, Archives: 1, Carried: 1, Reads: 2, Early: 1, Followed: 1, Replays: 1, Stops: 1, Refused: 1, Other: 1, Silent: 1}
		if r.Summary != want || len(r.Chains) != 1 || r.Chains[0] != (watch.Chain{Slot: 1, Job: 1, NextJob: 3, Archive: 9, Read: 11, Resume: 14, Carried: true}) {
			t.Fatalf("incorrect counts or chain: %+v %+v", r.Summary, r.Chains)
		}
		buf.Reset()
		if e = run(append(wrong, "-replay", log), strings.NewReader(""), &buf); !errors.Is(e, watch.ErrTrace) || buf.Len() != 0 {
			t.Fatal("wrong pair allowed")
		}
		if e = os.WriteFile(log, raw[:len(raw)-2], 0600); e != nil {
			t.Fatal(e)
		}
		if e = run(append(args, "-replay", log, "-html"), strings.NewReader(""), &buf); !errors.Is(e, watch.ErrTrace) || buf.Len() != 0 {
			t.Fatal("truncated log allowed")
		}
	}
}

func TestStartupRefusals(t *testing.T) {
	dir, args := pair(t, 0)
	_, wrong := pair(t, 1)
	var b bytes.Buffer
	for _, argv := range [][]string{
		{}, {"other"}, {"-version", "-dir", dir}, {"-unknown", "SENSITIVE-TAG"},
		args, append(args, "-mcp"), append(args, "-replay", "x", "-mcp", "-dir", dir),
		append(args, "-mcp", "-dir", dir, "-limit", "0"),
		append(args, "-mcp", "-dir", dir, "-limit", "65"),
		append(args, "-mcp", "-dir", dir, "-html"),
		append(args, "-mcp", "-dir", filepath.Join(dir, "missing")),
		append(args, "-replay", "x", "-dir", dir),
		append(args, "-replay", "x", "-limit", "1"),
		{"-scenario", args[1], "-review", wrong[3], "-mcp", "-dir", dir},
		{"-scenario", "SENSITIVE-TAG", "-review", wrong[3], "-mcp", "-dir", dir},
	} {
		e := run(argv, strings.NewReader(trial()), &b)
		if e == nil || strings.Contains(e.Error(), "SENSITIVE-TAG") || b.Len() != 0 {
			t.Fatalf("accepted or exposed invalid startup: %v", e)
		}
	}
	if dirs, _ := filepath.Glob(filepath.Join(dir, "session-*")); len(dirs) != 0 {
		t.Fatal("startup left files")
	}
	if e := run([]string{"-version"}, nil, &b); e != nil || b.String() != version+"\n" {
		t.Fatal("version")
	}
	b.Reset()
	if e := run([]string{"-h"}, nil, &b); e != nil || !strings.Contains(b.String(), "-replay") {
		t.Fatal("help")
	}
}

func TestPartialCapture(t *testing.T) {
	dir, args := pair(t, 0)
	tooMany := strings.Repeat("{}\n", 36)
	err := run(append(args, "-mcp", "-dir", dir, "-limit", "1"), strings.NewReader(tooMany), io.Discard)
	if err != watch.ErrBudget {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "session-*", "*"))
	if len(files) != 1 || filepath.Base(files[0]) != "events.jsonl" {
		t.Fatal("unexpected report on incomplete session")
	}
	if e := run(append(args, "-replay", files[0]), nil, io.Discard); e != watch.ErrTrace {
		t.Fatal("replayed incomplete log")
	}
}

func TestFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "regular")
	if e := os.WriteFile(path, []byte("123"), 0600); e != nil {
		t.Fatal(e)
	}
	if b, e := readFile(path, 3); e != nil || string(b) != "123" {
		t.Fatal(e)
	}
	if _, e := readFile(path, 2); e != errFile {
		t.Fatal("oversized file")
	}
	if _, e := readFile(dir, 2048); e != errFile {
		t.Fatal("accepted directory")
	}
	link := filepath.Join(dir, "link")
	if os.Symlink(path, link) == nil {
		if _, e := readFile(link, 3); e != errFile {
			t.Fatal("accepted symlink")
		}
	}
}
