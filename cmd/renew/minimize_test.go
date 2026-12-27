package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/renew"
)

func TestMinimizeAndGuard(t *testing.T) {
	const source = "../../examples/intake/mine-private.csv"
	const standard = "../../examples/intake/mine-twelve.csv"
	for _, args := range [][]string{
		{"-minimize"}, {"-minimize=false"}, {"-minimize", "-events=false"},
		{"-events", "-minimize", "-minimize=true"}, {"--events", "-minimize", "--minimize=false"},
	} {
		invoke(t, 2, "", append([]string{"-input", source}, args...)...)
	}
	invoke(t, 1, "", "-events", "-input", source)
	invoke(t, 1, "", "-events", "-minimize=false", "-input", source)
	d := t.TempDir()
	baseline, dst := filepath.Join(d, "approved.zip"), filepath.Join(d, "fresh.zip")
	r := status(t, 0, "-events", "-input", standard, "-out", baseline, "-zip")
	src, e := os.ReadFile(source)
	if e != nil {
		t.Fatal(e)
	}
	body := strings.ReplaceAll(string(src), "演练人员", canary)
	args := []string{"-events", "-sensitivity", "-input", "-", "-minimize", "-base", baseline, "-expect", r.CandidateSHA}
	txt := invoke(t, 0, body, args...)
	if !strings.Contains(txt, "已去除人员、联系方式、备注列") || !strings.Contains(txt, "临时换号") {
		t.Fatal(txt)
	}
	report := invoke(t, 0, body, append(args, "-json", "-out", dst, "-zip")...)
	var got renew.Report
	if json.Unmarshal([]byte(report), &got) != nil || got.Status != "same" || got.Sensitivity == nil || got.Sensitivity.State != "stable" ||
		got.Minimization == nil || !got.Minimization.LocalKeys || !got.Minimization.People || !got.Minimization.Contact || !got.Minimization.Notes {
		t.Fatal(got.Status, got.Sensitivity, got.Minimization)
	}
	first, e := os.ReadFile(baseline)
	next, f := os.ReadFile(dst)
	if e != nil || f != nil || !bytes.Equal(first, next) {
		t.Fatal("changed ZIP")
	}
	for _, residue := range []string{"演练人员", "LOCAL-", canary, "值班员工", "联系电话", "虚构分机", "演练用,此列不参与生成"} {
		if strings.Contains(report, residue) || strings.Contains(txt, residue) {
			t.Fatal("unexpected source value")
		}
	}
	for _, field := range []string{"详细地址", "站点", "其它信息", "联系电话", "姓 名"} {
		invalid := strings.Replace(body, "值班员工", field, 1)
		invoke(t, 1, invalid, args...)
	}
}

func TestMinimizedUnchangedBatches(t *testing.T) {
	d := t.TempDir()
	book := "../../examples/intake/mine-mapping.json"
	raw, e := os.ReadFile("../../examples/intake/mine-codes.csv")
	if e != nil {
		t.Fatal(e)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	for i := range lines {
		extra := ",备注"
		if i > 0 {
			extra = "," + canary
		}
		lines[i] += extra
	}
	body := strings.Join(lines, "\n")
	args := []string{"-minimize", "-mapping", book, "-events", "-input", "-", "-json"}
	for _, guard := range []bool{false, true} {
		dst := filepath.Join(d, "blocked")
		rc, flags := 0, append([]string{}, args...)
		if guard {
			rc = 3
			flags = append(flags, "-sensitivity", "-out", dst)
		}
		var got renew.Report
		if e = json.Unmarshal([]byte(invoke(t, rc, body, flags...)), &got); e != nil || got.Minimization == nil || !got.Minimization.Notes || got.Minimization.People || got.Minimization.Contact ||
			got.Exportable == guard || strings.Contains(string(got.CandidateSHA), canary) {
			t.Fatal(e, got.Status)
		}
		if _, e := os.Lstat(dst); !os.IsNotExist(e) {
			t.Fatal("wrote held batch")
		}
	}
}
