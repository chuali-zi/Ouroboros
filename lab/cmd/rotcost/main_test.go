package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// Five different rational means all display as 1000 ns/op. Sorting by
// elapsed time or the displayed ns/op would lose the intended result.
func TestIndependentExactMedians(t *testing.T) {
	raw := series{
		{2000000, 2000000500, 9, 7},
		{1000000, 1000000800, 1, 1},
		{3000000, 3000002100, 100, 45},
		{4000000, 4000000800, 99, 34},
		{5000000, 5000000500, 17, 3},
	}
	for _, x := range raw {
		if display(x) != "1000" {
			t.Fatal(x)
		}
	}
	m, lo, hi := raw.summary()
	if m.time(1).RatString() != "4000001/4000" || m.time(64).FloatString(11) != "15.62500390625" ||
		m.allocated != 17 || m.allocs != 7 || lo != raw[4] || hi != raw[1] {
		t.Fatal("ordered or rounded the wrong metric", m, lo, hi)
	}
}

func TestGoFormatting(t *testing.T) {
	for _, x := range []sample{
		{runs: 1000000000, elapsed: 1001001001},
		{runs: 120000000, elapsed: 1200456789},
		{runs: 12000000, elapsed: 1200456789},
		{runs: 1400000, elapsed: 1200456789},
		{runs: 100000, elapsed: 1200456789},
		{runs: 301, elapsed: 1200456789},
	} {
		br := testing.BenchmarkResult{N: int(x.runs), T: time.Duration(x.elapsed)}
		f := strings.Fields(br.String())
		if len(f) != 3 || f[1] != display(x) {
			t.Fatalf("Go reports %s, recomputed %s", br.String(), display(x))
		}
	}
}

const capture = "../../results/rotation-cost.txt"

func readCost(t *testing.T, name string) []byte {
	t.Helper()
	v, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestCapturedReport(t *testing.T) {
	raw := readCost(t, capture)
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != "8fb482d0db07fc1dc5393a015526c7ccf25863c30117af4b3bc9b1b3077583a0" {
		t.Fatal("saved benchmark changed")
	}
	got, err := decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []struct {
		median, low, high string
		allocated, allocs int64
	}{
		{"1.487", "1.362", "1.576", 0, 0},
		{"208.556", "198.562", "224.342", 42145, 387},
		{"1026.423", "944.251", "1072.974", 395447, 5786},
		{"853.262", "786.474", "901.539", 295575, 2857},
	} {
		m, lo, hi := got[i].summary()
		if m.time(1000).FloatString(3) != want.median || lo.time(1000).FloatString(3) != want.low ||
			hi.time(1000).FloatString(3) != want.high || m.allocated != want.allocated || m.allocs != want.allocs {
			t.Fatalf("unexpected summary for %s", workloads[i].key)
		}
	}
	var out bytes.Buffer
	if err := run([]string{capture}, &out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), readCost(t, "../../results/rotation-cost.md")) {
		t.Fatal("saved report is stale")
	}
	if run(nil, io.Discard) == nil {
		t.Fatal("missing path accepted")
	}
}

func TestRejectMalformedCapture(t *testing.T) {
	raw := string(readCost(t, capture))
	lines := strings.Split(raw, "\n")
	n := len(header)
	bad := func(text string) {
		t.Helper()
		var b bytes.Buffer
		if text == raw || report(&b, []byte(text)) == nil || b.Len() != 0 {
			t.Fatal("invalid capture accepted or partial output")
		}
	}
	for _, ed := range [][2]string{
		{"goos: linux", "goos: darwin"}, {"goarch: amd64", "goarch: arm64"}, {"cmd/rotation", "internal/rotation"},
		{"9V74", "other CPU"}, {"plain64", "decide64"}, {"mcp64", "plain64"}, {"pair", "unknown"},
		{"PASS", "FAIL"}, {lines[n] + "\n", ""}, {lines[n] + "\n", lines[n] + "\n" + lines[n] + "\n"},
		{"8897 input-B/op", "8896 input-B/op"}, {"82684 output-B/op", "82683 output-B/op"},
	} {
		bad(strings.Replace(raw, ed[0], ed[1], 1))
	}
	for i, value := range []string{"other", "0", "nan", "ms/op", "16.00", "other/op", "0", "seconds", "01", "other", "9999", "other", "-1", "kb", "-1", "allocations"} {
		f := strings.Fields(lines[n])
		f[i] = value
		bad(strings.Replace(raw, lines[n], strings.Join(f, " "), 1))
	}
	bad(raw[:len(raw)-1])
	bad(raw + "\n")
	bad(strings.Repeat("x", limit+1))
}
