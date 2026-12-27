package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/mcp"
	"github.com/chuali-zi/Ouroboros/internal/reviewpair"
	"github.com/chuali-zi/Ouroboros/internal/rotation"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func example(t testing.TB, sample string, index int) (string, string) {
	t.Helper()
	raw, err := os.ReadFile("../../examples/adapt/" + sample)
	if err != nil {
		t.Fatal(err)
	}
	choices, err := adapt.AnalyzeAll(raw, "auto")
	clear(raw)
	if err != nil || len(choices) <= index {
		t.Fatal(err)
	}
	o, err := choices[index].Render(1)
	if err != nil {
		t.Fatal(err)
	}
	review, err := o.Review()
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	path := filepath.Join(d, "LOCAL-SCENE.json")
	rp := filepath.Join(d, "LOCAL-REPORT.json")
	if os.WriteFile(path, o.Scenario, 0600) != nil || os.WriteFile(rp, review, 0600) != nil {
		t.Fatal("fixture")
	}
	return path, rp
}

func TestRunSequence(t *testing.T) {
	path, _ := example(t, "mine-branches.csv", 0)
	lines := []string{"plan", "1 1 return", "1 1 advance", "2 1 return", "3 1 advance", "4 1 advance", "5 1 advance", "6 1 advance", "6 1 advance", "6 2 advance", "7 1 advance", "read 4", "read 9", "stop", "view", "LOCAL-DO-NOT-ECHO"}
	codes := []rotation.Status{rotation.OK, rotation.Start, rotation.OK, rotation.OK, rotation.OK, rotation.OK, rotation.OK, rotation.OK, rotation.Replayed, rotation.Conflict, rotation.Exhausted, rotation.OK, rotation.Missing, rotation.Exhausted, rotation.OK, rotation.Invalid}
	var out bytes.Buffer
	args := []string{"-limit", "6", "-scenario", path}
	// Last line need not end in LF. Short reads must not change a command.
	if e := run(args, iotest.OneByteReader(strings.NewReader(strings.Join(lines, "\r\n"))), &out); e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(out.Bytes(), []byte("LOCAL-")) || bytes.Count(out.Bytes(), []byte("\n")) != len(lines) {
		t.Fatal("bad framing or echoed text")
	}
	d := json.NewDecoder(&out)
	var results []rotation.Result
	for i, code := range codes {
		var r rotation.Result
		if d.Decode(&r) != nil || r.Status != code {
			t.Fatalf("line %d: %#v", i, r)
		}
		results = append(results, r)
	}
	if d.Decode(new(any)) != io.EOF || results[0].Plan.Profile != "33cb69bcc1e70b81" {
		t.Fatal("extra or mismatched output")
	}
	archived := results[7]
	j := archived.View.Jobs[0]
	if !j.Carried || j.ID != 3 || j.Source != 1 || j.Total != 2 || archived.Receipt.Kind != "archive" || archived.View.Step != 6 || !reflect.DeepEqual(archived.Receipt, results[8].Receipt) {
		t.Fatal(archived)
	}
	if !reflect.DeepEqual(results[11].Receipt, results[5].Receipt) || !reflect.DeepEqual(results[11].View, archived.View) {
		t.Fatal("read changed receipt or returned stale view")
	}
	out.Reset()
	if run(args, strings.NewReader("plan\n"), &out) != nil {
		t.Fatal("restart")
	}
	var r rotation.Result
	if json.Unmarshal(out.Bytes(), &r) != nil || !reflect.DeepEqual(r, results[0]) {
		t.Fatal("state crossed sessions")
	}
}

func TestFileGatesAndUsage(t *testing.T) {
	dir := t.TempDir()
	invalid := filepath.Join(dir, "LOCAL-PATH.json")
	tooBig := filepath.Join(dir, "LOCAL-LARGE.json")
	if os.WriteFile(invalid, []byte(`{"name":"LOCAL-RAW"}`), 0600) != nil || os.WriteFile(tooBig, make([]byte, scene.MaxConfigBytes+1), 0600) != nil {
		t.Fatal("fixture")
	}
	path, review := example(t, "mine-branches.csv", 0)
	other, _ := example(t, "mine-branches.csv", 1)
	header, basic := example(t, "mine-fields.json", 0)
	for _, c := range []struct {
		args []string
		want error
	}{
		{nil, errUsage}, {[]string{"-unknown", "LOCAL"}, errUsage}, {[]string{"LOCAL"}, errUsage},
		{[]string{"-limit", "0", "-scenario", path}, errUsage}, {[]string{"-limit", "1000001", "-scenario", path}, errUsage},
		{[]string{"-scenario", invalid}, rotation.ErrProfile}, {[]string{"-scenario", tooBig}, errRead},
		{[]string{"-scenario", dir}, errRead}, {[]string{"-scenario", filepath.Join(dir, "LOCAL-MISSING")}, errRead},
		{[]string{"-mcp", "-scenario", path}, errUsage}, {[]string{"-scenario", path, "-review", review}, errUsage},
		{[]string{"-mcp", "-scenario", path, "-review", tooBig}, errRead},
		{[]string{"-mcp", "-scenario", other, "-review", review}, reviewpair.ErrPair},
		{[]string{"-mcp", "-scenario", header, "-review", basic}, reviewpair.ErrPair},
		{[]string{"-mcp", "-scenario", path, "-review", invalid}, reviewpair.ErrPair},
	} {
		var out bytes.Buffer
		if e := run(c.args, strings.NewReader("view\n"), &out); e != c.want || out.Len() != 0 || strings.Contains(e.Error(), "LOCAL") {
			t.Fatalf("expected %v, got %v", c.want, e)
		}
	}
	for k, word := range map[string]string{"-version": version, "-h": "-mcp"} {
		var out bytes.Buffer
		if e := run([]string{k}, strings.NewReader(""), &out); e != nil || !strings.Contains(out.String(), word) {
			t.Fatal(k, e)
		}
	}
}

type brokenOutput struct{}

func (brokenOutput) Write([]byte) (int, error) { return 0, errors.New("LOCAL-WRITE") }

func TestIOBudgets(t *testing.T) {
	path, review := example(t, "mine-branches.csv", 0)
	rules, e := load(path, review)
	if e != nil {
		t.Fatal(e)
	}
	for _, m := range []bool{false, true} {
		n := rotation.MaxLine
		op := "view"
		if m {
			n = mcp.MaxMessage
			op = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
		}
		for _, size := range []int{n - 1, n, n + 1, n * 2} {
			input := op + strings.Repeat(" ", size-len(op)) + "\r\n"
			var out bytes.Buffer
			e := session(rules, 2, m, strings.NewReader(input), &out)
			if size <= n && (e != nil || !json.Valid(out.Bytes())) || size > n && (e != errLine || out.Len() > 0) {
				t.Fatal(size, m, e)
			}
		}
		for _, lines := range []int{35, 36} {
			var out bytes.Buffer
			e := session(rules, 1, m, strings.NewReader(strings.Repeat(op+"\n", lines)), &out)
			if lines == 35 && e != nil || lines == 36 && e != errBudget || bytes.Count(out.Bytes(), []byte("\n")) != 35 {
				t.Fatal(e)
			}
		}
		if session(rules, 0, m, strings.NewReader(""), io.Discard) != errUsage ||
			session(rules, 1, m, iotest.ErrReader(errors.New("LOCAL-INPUT")), io.Discard) != errLine ||
			session(rules, 1, m, strings.NewReader(op), brokenOutput{}) != errOutput {
			t.Fatal("input/output failure")
		}
	}
}

func TestLocalToolTransport(t *testing.T) {
	path, review := example(t, "mine-branches.csv", 1)
	var out bytes.Buffer
	sample := `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"LOCAL-CLIENT","version":"1"},"capabilities":{}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"handover_plan"}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"handover_decide","arguments":{"action":"advance","step":1,"slot":1}}}
`
	if e := run([]string{"-mcp", "-scenario", path, "-review", review}, strings.NewReader(sample), &out); e != nil {
		t.Fatal(e)
	}
	lines := bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n"))
	if len(lines) != 3 || bytes.Contains(out.Bytes(), []byte("LOCAL-")) || !bytes.Contains(lines[1], []byte("当班派车记录")) || bytes.Contains(out.Bytes(), []byte("review_notes")) || !bytes.Contains(lines[2], []byte(`"step":1`)) {
		t.Fatal("bad transport output")
	}
}
