package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOptionalWholeOrderCheck(t *testing.T) {
	nine, twelve := "../../examples/intake/mine-nine.csv", "../../examples/intake/mine-twelve.csv"
	for _, args := range [][]string{
		{"-sensitivity"}, {"-sensitivity=false"},
		{"-events", "-sensitivity", "-sensitivity=false"},
		{"-events=false", "-sensitivity"},
		{"-events", "-sensitivity=maybe"},
	} {
		invoke(t, 2, "", append([]string{"-input", nine}, args...)...)
	}
	raw, err := os.ReadFile(nine)
	if err != nil {
		t.Fatal(err)
	}
	input := strings.ReplaceAll(string(raw), "DEMO-", canary+"-")
	if !strings.Contains(invoke(t, 3, input, "-input", "-", "-sensitivity", "-events"), "少一张完整工单") {
		t.Fatal("no scope in text report")
	}
	if !strings.Contains(invoke(t, 0, "", "-events", "-sensitivity", "-input", twelve), "合成文件均不变") {
		t.Fatal("missing result")
	}
	for _, zip := range []bool{true, false} {
		root := t.TempDir()
		base, dest := filepath.Join(root, "base"), filepath.Join(root, "new")
		args := []string{"-events", "-input", nine, "-out", base}
		if zip {
			args = append(args, "-zip")
		}
		first := status(t, 0, args...)
		if first.Sensitivity != nil {
			t.Fatal("unexpected sensitivity")
		}
		follow := []string{"-base", base, "-expect", first.CandidateSHA, "-out", dest, "-events", "-sensitivity"}
		if zip {
			follow = append(follow, "-zip")
		}
		held := status(t, 3, append(follow, "-input", nine)...)
		if held.Status != "review" || held.Sensitivity == nil || held.Sensitivity.State != "changed" || held.BaselineSHA != held.CandidateSHA {
			t.Fatal("missed sampling change")
		}
		if _, e := os.Lstat(dest); !os.IsNotExist(e) {
			t.Fatal("blocked destination written")
		}
		stable := status(t, 0, append(follow, "-input", twelve)...)
		if stable.Status != "same" || stable.Sensitivity == nil || stable.Sensitivity.State != "stable" || stable.CandidateSHA != first.CandidateSHA {
			t.Fatal("stable batch")
		}
		if zip {
			a, e := os.ReadFile(base)
			b, f := os.ReadFile(dest)
			if e != nil || f != nil || !bytes.Equal(a, b) {
				t.Fatal("zip differs")
			}
		}
		if got := status(t, 0, "-events", "-input", twelve, "-base", dest, "-expect", first.CandidateSHA); got.Status != "same" {
			t.Fatal("files differ")
		}
	}
}
