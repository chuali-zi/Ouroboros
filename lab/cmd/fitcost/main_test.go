package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

const capture = "../../results/adapt-cost.txt"

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestRecordedReport(t *testing.T) {
	raw := read(t, capture)
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != "fc0f63ec2aa49ab3d17dab144dc4c160ebe19082cd752477db173121b6b4c20b" {
		t.Fatal("saved capture changed")
	}
	got, err := decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	for i, x := range []struct {
		median sample
		lo, hi uint64
	}{
		{sample{743099, 202255, 1954}, 590575, 1024880},
		{sample{921460, 161892, 1702}, 643611, 981484},
		{sample{1072944, 237387, 2498}, 935497, 1158627},
		{sample{11336974, 3184445, 37100}, 10138001, 12315327},
	} {
		median, lo, hi := got[i][2].summary()
		if median != x.median || lo != x.lo || hi != x.hi {
			t.Errorf("combined %d: %v %d..%d", i, median, lo, hi)
		}
	}
	var out bytes.Buffer
	if err := run([]string{capture}, &out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), read(t, "../../results/adapt-cost.md")) {
		t.Fatal("stale benchmark report")
	}
}

func TestMediansAreIndependent(t *testing.T) {
	s := series{{4000, 2, 5}, {1000, 3, 2}, {5000, 1, 3}, {3000, 5, 4}, {2000, 4, 1}}
	m, lo, hi := s.summary()
	if m != (sample{3000, 3, 3}) || lo != 1000 || hi != 5000 {
		t.Fatal(m, lo, hi)
	}
}

func TestRejectBadCapture(t *testing.T) {
	raw := string(read(t, capture))
	row := strings.Split(raw, "\n")[len(header)] + "\n"
	for _, edit := range [][2]string{
		{"linux", "darwin"}, {"amd64", "arm64"}, {"9V74", "unknown"}, {"internal/adapt", "another"},
		{row, ""}, {row, row + row}, {"fields/read", "fields/render"}, {"two-flows/combined", "drainage/combined"},
		{"222949", "0"}, {"4538", "-1"}, {"4538", "1.2"}, {"1272", "18446744073709551616"}, {"35 allocs/op", "0 allocs/op"},
		{"ns/op", "us/op"}, {"MB/s", "MiB/s"}, {"27.99 MB/s", ""}, {"27.99", "28.50"}, {"27.99", "NaN"},
		{"B/op", "B/s"}, {"allocs/op", "allocs"}, {"PASS\n", "FAIL\n"}, {"PASS\n", "PASS"}, {"PASS\n", "PASS\nextra\n"},
	} {
		changed := strings.Replace(raw, edit[0], edit[1], 1)
		var out bytes.Buffer
		if changed == raw || report(&out, []byte(changed)) == nil || out.Len() != 0 {
			t.Errorf("failed to reject edit %q -> %q", edit[0], edit[1])
		}
	}
	for _, raw := range [][]byte{nil, []byte("\n"), bytes.Repeat([]byte("\n"), limit+1)} {
		if _, err := decode(raw); err == nil {
			t.Error("accepted bad size")
		}
	}
	if run(nil, io.Discard) == nil || run([]string{capture, capture}, io.Discard) == nil {
		t.Fatal("expected exactly one input")
	}
}
