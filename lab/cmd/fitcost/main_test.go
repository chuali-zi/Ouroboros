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
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != "056198be26ace535c1ebd3c0a26873350dfd061a564a35a0fb17dbb7f7d01e24" {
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
		{sample{667577, 202707, 1959}, 542933, 687499},
		{sample{628198, 151891, 1691}, 448275, 727106},
		{sample{812475, 227145, 2490}, 614077, 1001148},
		{sample{1083456, 292692, 3519}, 1035239, 1179220},
		{sample{9948233, 1771339, 35040}, 9490531, 10645319},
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
		{"339216", "0"}, {"4319", "-1"}, {"4319", "1.2"}, {"1720", "18446744073709551616"}, {"40 allocs/op", "0 allocs/op"},
		{"ns/op", "us/op"}, {"MB/s", "MiB/s"}, {"29.41 MB/s", ""}, {"29.41", "28.50"}, {"29.41", "NaN"},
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
