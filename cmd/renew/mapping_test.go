package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/intake"
)

const (
	sequenceCSV = "../../examples/intake/mine-sequence.csv"
	codedCSV    = "../../examples/intake/mine-codes.csv"
	codebook    = "../../examples/intake/mine-mapping.json"
)

func TestMappingCLI(t *testing.T) {
	d := t.TempDir()
	plain, coded := filepath.Join(d, "plain.zip"), filepath.Join(d, "coded.zip")
	x := invoke(t, 0, "", "-events", "-json", "-input", sequenceCSV, "-zip", "-out", plain)
	y := invoke(t, 0, "", "-events", "-json", "-input", codedCSV, "-mapping", codebook, "-zip", "-out", coded)
	a, ea := os.ReadFile(plain)
	b, eb := os.ReadFile(coded)
	if ea != nil || eb != nil || x != y || len(a) == 0 || !bytes.Equal(a, b) {
		t.Fatal("standard and enterprise inputs did not produce identical reports and archives")
	}
	raw, e := os.ReadFile(codedCSV)
	if e != nil {
		t.Fatal(e)
	}
	same := invoke(t, 0, string(raw), "-input", "-", "-events", "-mapping", codebook, "-base", plain)
	if !strings.Contains(same, "合成文件一致") || !strings.Contains(same, "运输交接") {
		t.Fatal("same synthetic batch failed")
	}
	for _, word := range []string{"动作码", "排班码", "DEMO-01", "编码域", "单据流水", "B32", "mine-mapping", "ouroboros-mapping-v1"} {
		if strings.Contains(x, word) || strings.Contains(same, word) || bytes.Contains(b, []byte(word)) {
			t.Fatal("private label in output")
		}
	}

	for _, args := range [][]string{
		{"-mapping", codebook},
		{"-events=false", "-mapping", codebook},
		{"-events", "-mapping", ""},
		{"-events", "-mapping", "-"},
		{"-events", "-mapping", codebook, "--mapping=" + codebook},
		{"-events", "-mapping", codebook, "--events=false"},
	} {
		invoke(t, 2, "", append([]string{"-input", codedCSV}, args...)...)
	}
}

func TestMappingErrorsNeverExport(t *testing.T) {
	d := t.TempDir()
	out := filepath.Join(d, "out")
	local := filepath.Join(d, canary+".json")
	runFile := func(csv, profile string) {
		t.Helper()
		invoke(t, 1, "", "-events", "-input", csv, "-mapping", profile, "-out", out, "-json")
		if _, err := os.Lstat(out); !os.IsNotExist(err) {
			t.Fatal("unapproved directory created", err)
		}
	}
	// A missing or empty explicit profile must not silently turn into a
	// successful direct import, even with a fully valid standard input.
	runFile(sequenceCSV, local)
	for _, payload := range []string{"", "{}", canary, strings.Repeat("X", intake.MaxMapping+1)} {
		if err := os.WriteFile(local, []byte(payload), 0600); err != nil {
			t.Fatal(err)
		}
		runFile(sequenceCSV, local)
	}
	raw, err := os.ReadFile(codedCSV)
	if err != nil {
		t.Fatal(err)
	}
	invoke(t, 1, strings.Replace(string(raw), "B32", canary, 1), "-events", "-mapping", codebook, "-input", "-", "-out", out, "-json")
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("invalid input exported", err)
	}
}
