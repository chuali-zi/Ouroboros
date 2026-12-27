package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
)

func TestHeaderOnlyCLI(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "PRIVATE-source.json")
	raw := []byte(`{"columns":["mine_site","haul_bench","PRIVATE-name","phone","附件数","case_id"]}`)
	if e := os.WriteFile(input, raw, 0600); e != nil {
		t.Fatal(e)
	}
	plan, e := adapt.PlanColumns(raw)
	if e != nil {
		t.Fatal(e)
	}
	body, e := json.MarshalIndent(plan, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	for _, x := range []struct {
		flag string
		want []byte
	}{
		{"-columns", append(body, '\n')}, {"-skeleton", []byte("矿区,井筒,工单号,环节,环节序号,附件数\n")},
	} {
		for _, args := range [][]string{{x.flag}, {x.flag, "-input", "-"}, {"-input", input, x.flag}} {
			var b bytes.Buffer
			if e := run(args, bytes.NewReader(raw), &b); e != nil || !bytes.Equal(b.Bytes(), x.want) {
				t.Errorf("%s output mismatch: %v", x.flag, e)
			}
			for _, s := range []string{"PRIVATE", "phone", "haul_bench", "mine_site", "case_id"} {
				if strings.Contains(b.String(), s) {
					t.Fatal("source returned by preflight")
				}
			}
		}
	}
	written, e := os.ReadDir(dir)
	if e != nil || len(written) != 1 {
		t.Fatal("created files during preflight", e)
	}
	again, e := os.ReadFile(input)
	if e != nil || !bytes.Equal(raw, again) {
		t.Fatal("changed local header", e)
	}
}

func TestHeaderCLIRejectsGenerationOptions(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "PRIVATE-output")
	for _, mode := range []string{"-columns", "-skeleton"} {
		for _, opts := range [][]string{
			{"-columns", "-skeleton"}, {"-sector", "medical"}, {"-sector", "auto"},
			{"-preview"}, {"-preview=false"}, {"-out", dest}, {"-out", "-"},
			{"-variant", "1"}, {"-scope", "0"}, {"-version"}, {mode + "=false"}, {"PRIVATE"},
		} {
			// Even explicitly supplied defaults are invalid. Option
			// validation must precede opening an input path.
			args := append([]string{"-input", filepath.Join(dir, "PRIVATE-missing"), mode}, opts...)
			var b bytes.Buffer
			if e := run(args, nil, &b); e != errUsage || b.Len() != 0 {
				t.Fatal(mode, e)
			}
		}
	}
	if names, err := os.ReadDir(dir); err != nil || len(names) > 0 {
		t.Fatal("side effect", err)
	}
}

type shortHeaderWriter struct{}

func (shortHeaderWriter) Write(b []byte) (int, error) { return len(b) - 1, nil }

func TestHeaderCLIRefusesRecordsWithoutOutput(t *testing.T) {
	for _, flag := range []string{"-columns", "-skeleton"} {
		for _, x := range []struct {
			input string
			want  error
		}{
			{"矿区,井筒\nx,PRIVATE", adapt.ErrColumns}, {`[{"行业":"矿业","姓名":"PRIVATE"}]`, adapt.ErrColumns},
			{"矿区,科室,PRIVATE", adapt.ErrMixed}, {"工单号,case_id,PRIVATE", adapt.ErrColumns},
			{strings.Repeat("a", adapt.MaxBytes+1), adapt.ErrLimit},
		} {
			var b bytes.Buffer
			err := run([]string{flag}, strings.NewReader(x.input), &b)
			if err != x.want || b.Len() != 0 || strings.Contains(err.Error(), "PRIVATE") {
				t.Fatal(flag, err)
			}
		}
		if e := run([]string{flag}, strings.NewReader("矿区,井筒"), shortHeaderWriter{}); e != errWrite {
			t.Fatal("short write", e)
		}
	}
}
