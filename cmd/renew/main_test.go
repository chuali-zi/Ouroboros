package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/renew"
	"github.com/chuali-zi/Ouroboros/internal/renewio"
)

const (
	example = "../../examples/adapt/mine-branches.csv"
	reduced = "../../examples/renew/mine-limited.csv"
	canary  = "LOCAL-DO-NOT-COPY"
)

func invoke(t testing.TB, want int, body string, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	code, e := run(args, strings.NewReader(body), &out)
	if code != want || (e != nil) != (want == 1 || want == 2) {
		t.Fatal(code, want, e)
	}
	if e != nil && (strings.Contains(e.Error(), canary) || out.Len() > 0) || strings.Contains(out.String(), canary) {
		t.Fatal("sensitive input exposed")
	}
	return out.String()
}

func status(t testing.TB, want int, args ...string) renew.Report {
	t.Helper()
	v := invoke(t, want, "", append(args, "-json")...)
	var r renew.Report
	if json.Unmarshal([]byte(v), &r) != nil || r.Schema != "ouroboros-renew-v1" || r.Exportable != (want == 0) {
		t.Fatal("invalid report")
	}
	return r
}

func TestFreshAndBlocked(t *testing.T) {
	for _, zip := range []bool{false, true} {
		d := t.TempDir()
		base := filepath.Join(d, canary)
		args := []string{"-input", example, "-out", base}
		if zip {
			args = append(args, "-zip")
		}
		first := status(t, 0, args...)
		if first.Status != "initial" {
			t.Fatal(first.Status)
		}
		invoke(t, 1, "", args...)
		r := status(t, 0, "-input", example, "-base", base, "-expect", first.CandidateSHA)
		if r.Status != "same" || r.CandidateSHA != first.CandidateSHA {
			t.Fatal(r)
		}
		dst := filepath.Join(d, "replacement")
		second := []string{"-input", reduced, "-base", base, "-out", dst}
		if zip {
			second = append(second, "-zip")
		}
		if r = status(t, 3, second...); r.Status != "review" {
			t.Fatal(r.Status)
		}
		if _, e := os.Lstat(dst); !os.IsNotExist(e) {
			t.Fatal("blocked candidate published")
		}
		invoke(t, 1, "", "-input", example, "-base", base, "-expect", strings.Repeat("0", 64), "-out", dst)
		invoke(t, 1, canary, "-input", "-", "-events", "-base", base, "-out", dst)
		amended := status(t, 0, "-input", example, "-base", base, "-variant", "2", "-out", dst)
		if amended.Status != "variant" {
			t.Fatal(amended.Status)
		}
		final := status(t, 0, "-input", example, "-base", dst)
		if final.Status != "same" || final.CandidateSHA != amended.CandidateSHA || final.After[0].Variant != 2 {
			t.Fatal(final)
		}
	}
}

func TestOldDirectoryNotWritable(t *testing.T) {
	d := t.TempDir()
	for _, src := range []string{example, "../../examples/adapt/warehouse.csv"} {
		base := filepath.Join(d, filepath.Base(src))
		first := status(t, 0, "-input", src, "-out", base)
		parents := []string{base}
		if len(first.After) > 1 {
			parents = append(parents, filepath.Join(base, "flow-01"), filepath.Join(base, "flow-02"))
		}
		for _, parent := range parents {
			args := []string{"-input", src, "-base", base, "-out", filepath.Join(parent, canary)}
			invoke(t, 1, "", args...)
			invoke(t, 1, "", append(args, "-zip")...)
		}
		alias := base + "-alias"
		if e := os.Symlink(base, alias); e == nil {
			if len(first.After) > 1 {
				args := []string{"-input", src, "-base", base, "-out", filepath.Join(alias, "flow-01", canary)}
				invoke(t, 1, "", args...)
				invoke(t, 1, "", append(args, "-zip")...)
			}
			invoke(t, 1, "", "-input", src, "-base", alias)
			invoke(t, 1, "", "-input", src, "-base", base, "-out", filepath.Join(alias, canary), "-zip")
		}
		same := status(t, 0, "-input", src, "-base", base)
		if same.Status != "same" || same.CandidateSHA != first.CandidateSHA {
			t.Fatal("old batch changed")
		}
	}
}

func TestReportsAndSamples(t *testing.T) {
	if invoke(t, 0, "", "-version") != version+"\n" {
		t.Fatal("version")
	}
	raw, e := os.ReadFile(example)
	if e != nil {
		t.Fatal(e)
	}
	d := t.TempDir()
	base := filepath.Join(d, "upper")
	body := strings.ReplaceAll(string(raw), "演练", canary)
	txt := invoke(t, 0, body, "-input", "-", "-out", base)
	if !strings.Contains(txt, "已另存") || !strings.Contains(txt, "矿用运输车") {
		t.Fatal(txt)
	}
	txt = invoke(t, 3, "", "-base", base, "-input", reduced)
	if !strings.Contains(txt, "暂停沿用") || !strings.Contains(txt, "旧 02") || !strings.Contains(txt, "新 01") {
		t.Fatal(txt)
	}
	_, e = renewio.Read(base)
	if e != nil {
		t.Fatal(e)
	}
	if txt = invoke(t, 0, "", "-events", "-input", "../../examples/intake/mine-time.csv"); !strings.Contains(txt, "已准备首批") {
		t.Fatal(txt)
	}
	if txt = invoke(t, 0, "", "-h"); !strings.Contains(txt, "退出码 3") {
		t.Fatal("help")
	}
	invoke(t, 1, "", "-base", filepath.Join(d, canary), "-input", example)
	invoke(t, 1, "", "-base", example, "-input", example)
	invoke(t, 1, "", "-input", filepath.Join(d, canary))
	invoke(t, 1, "", "-input", d)
	invoke(t, 1, strings.Repeat("x", adapt.MaxBytes+1), "-input", "-")
	badPath := filepath.Join(d, canary)
	if os.WriteFile(badPath, make([]byte, adapt.MaxBytes+1), 0600) != nil {
		t.Fatal("fixture")
	}
	invoke(t, 1, "", "-input", badPath)
	invoke(t, 1, "", "-input", example, "-base", badPath)
	invoke(t, 1, "", "-input", example, "-out", filepath.Join(d, canary, "blocked"))
	invoke(t, 1, "", "-input", example, "-variant", "10000")
}

func TestFlagErrorsNeverEcho(t *testing.T) {
	for _, args := range [][]string{
		{}, {"-input", ""}, {"-input", example, "-base", ""}, {"-input", example, "-out", ""},
		{"-input", example, "-expect", canary}, {"-input", example, "-zip"},
		{"-input", example, "-base", canary, "--base=" + canary},
		{"-input", example, "-json", "-json=false"},
		{"-input", example, "-variant", canary}, {"--" + canary}, {"-input", example, canary},
		{"-input", example, "-base", canary, "-expect", ""},
	} {
		invoke(t, 2, "", args...)
	}
}

type short struct{}

func (short) Write([]byte) (int, error) { return 0, nil }
func TestOutputError(t *testing.T) {
	if c, e := run([]string{"-input", example}, nil, short{}); c != 1 || e != errOut {
		t.Fatal("write lost")
	}
}
