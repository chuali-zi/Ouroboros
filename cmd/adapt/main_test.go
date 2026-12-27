package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestNewOutputOnly(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "PRIVATE-input.csv")
	const csv = "矿区,巷道,负责人,备注\nPRIVATE-site,PRIVATE-lane,PRIVATE-name,PRIVATE-address\n"
	if err := os.WriteFile(input, []byte(csv), 0600); err != nil {
		t.Fatal(err)
	}
	d := filepath.Join(dir, "derived")
	var capture bytes.Buffer
	args := []string{"-input", input, "-out", d}
	if err := run(args, nil, &capture); err != nil {
		t.Fatal(err)
	}
	names, e := os.ReadDir(d)
	if e != nil || len(names) != 2 {
		t.Fatal(names, e)
	}
	for _, n := range names {
		info, e := n.Info()
		if e != nil || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			t.Fatal("output permissions", e)
		}
	}
	b, e := os.ReadFile(filepath.Join(d, "scenario.json"))
	if e != nil {
		t.Fatal(e)
	}
	w, e := scene.Compile(b)
	if e != nil {
		t.Fatal(e)
	}
	review, e := os.ReadFile(filepath.Join(d, "review.json"))
	var r adapt.Report
	if e != nil || json.Unmarshal(review, &r) != nil || w.ID() != r.Scenario || r.Code != "mining" {
		t.Fatal(r, e)
	}
	for _, s := range []string{capture.String(), string(review), string(b)} {
		if strings.Contains(s, "PRIVATE") {
			t.Fatal("source returned to caller")
		}
	}
	if err := run(args, nil, &capture); !errors.Is(err, errWrite) {
		t.Fatal(err)
	}
	unchanged, _ := os.ReadFile(input)
	if string(unchanged) != csv {
		t.Fatal("input mutated")
	}
	for _, c := range []struct {
		args []string
		want []byte
	}{
		{[]string{"-preview", "-out", d}, review}, {[]string{"-out", "-"}, b},
	} {
		capture.Reset()
		if e = run(c.args, strings.NewReader(csv), &capture); e != nil || !bytes.Equal(capture.Bytes(), c.want) {
			t.Fatal("pipe and disk outputs differ", e)
		}
	}
}

func TestRejectWithoutQuotingValues(t *testing.T) {
	tmp := t.TempDir()
	out := filepath.Join(tmp, "PRIVATE-output")
	for i, c := range []struct {
		args []string
		body string
		want error
	}{
		{[]string{"-input", filepath.Join(tmp, "PRIVATE-missing")}, "", errRead},
		{[]string{"-input", tmp}, "", errRead},
		{[]string{"-PRIVATE"}, "", errUsage},
		{[]string{"-variant", "PRIVATE"}, "", errUsage},
		{[]string{"-variant", "0"}, "", errUsage},
		{[]string{"-sector", "PRIVATE"}, "矿区,巷道", adapt.ErrOption},
		{nil, "行业,备注\nPRIVATE,PRIVATE", adapt.ErrUnsupported},
		{nil, "工单号,员工\n1,PRIVATE", adapt.ErrWeak},
		{nil, "工单号,员工\n1,PRIVATE,2", adapt.ErrFormat},
		{nil, "矿区,科室,PRIVATE", adapt.ErrMixed},
		{nil, strings.Repeat("x", adapt.MaxBytes+1), adapt.ErrLimit},
	} {
		var capture bytes.Buffer
		err := run(append(c.args, "-out", out), strings.NewReader(c.body), &capture)
		if !errors.Is(err, c.want) || capture.Len() != 0 || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("case %d returned %v", i, err)
		}
		if _, e := os.Stat(out); !os.IsNotExist(e) {
			t.Fatal("output created on error")
		}
	}
}
