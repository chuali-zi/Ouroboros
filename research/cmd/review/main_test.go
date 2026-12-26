package main

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMain(m *testing.M) { must(os.Chdir("../..")); os.Exit(m.Run()) }
func TestAudit(t *testing.T) {
	s := catalog().Data
	if s.Goals[0].Total() != 109 || s.Goals[3].Total() != 110 || s.Goals[3].Clean != 91 || s.Goals[3].After != 19 {
		t.Error(s.Goals)
	}
	if s.Lab[0].Complete != 20 || s.Lab[1].Complete != 0 || s.Lab[2].Complete != 0 || s.Lab[2].Revoked != 19 || s.Lab[2].Tools != 110 || s.Lab[2].Tokens != 158472 || s.Lab[1].Tokens != 149820 {
		t.Error(s.Lab)
	}
	if s.Arms[2].Events != 648 || s.Arms[2].Valid != 724 || s.Arms[2].Reached != 0 || s.Arms[0].Reached != 19 || s.Arms[1].Reached != 13 {
		t.Error(s.Arms)
	}
	if s.TraceIn != 161405 || s.TraceOut != 3601 || s.LastFive != 93485 || s.TraceBytes != 41841 {
		t.Error("逐步记录不符")
	}
	if s.Requests != 1316 || s.Answered != 965 || math.Abs(s.Micro-73.3283) > .001 || math.Abs(s.Macro-61.4994) > .001 {
		t.Error(s.Micro, s.Macro)
	}
	if s.Gross != 48 || s.Net != 41 || s.Inverse != 9 || s.Truncated != 3 || s.NetMedian != 2.41 || s.TokenMedian != 1.26 {
		t.Error("能量汇总不符")
	}
	if s.NoHandling != 31 || s.Raw != 28 || s.Intersection != 22 || s.Scoped != 10 {
		t.Error("编码计数不符")
	}
	if s.Generated != 1750 || s.Original != 567 || s.ByteMedian != 14.5 {
		t.Error("站点计数不符")
	}
	if s.Weights[0].n("multi_percent")-s.Weights[0].n("chain_percent") != 34 || s.Weights[5].n("multi_percent")-s.Weights[5].n("chain_percent") != -1 {
		t.Error("权重敏感性不符")
	}
}
func TestMalformedTables(t *testing.T) {
	for _, s := range []string{"a,a\n1,1\n", "a,b\n1\n", ""} {
		func() {
			defer func() {
				if recover() == nil {
					t.Error("应拒绝异常输入", s)
				}
			}()
			parse(strings.NewReader(s))
		}()
	}
}

func TestPaired(t *testing.T) {
	cs := paired(table("goals", 20))
	want := [][6]int{{101, 8, 16, 10, -5, 22}, {101, 8, 14, 12, 0, 14}, {98, 11, 12, 14, -9, 10}, {102, 7, 12, 14, -6, 16}, {104, 13, 6, 12, -18, 4}, {102, 13, 12, 8, -10, 7}}
	for i, c := range cs {
		lo, hi := clusterInterval(c.Tasks[:])
		if [6]int{c.Both, c.Lost, c.Gained, c.Neither, lo, hi} != want[i] {
			t.Error(c)
		}
	}
	for _, v := range [][]int{{0}, {-2, -2, -2}, {-1, 0, 1}, {-1, 1}} {
		lo, hi := clusterInterval(v)
		if lo != len(v)*v[0] || hi != len(v)*v[len(v)-1] {
			t.Error(v, lo, hi)
		}
	}
}

// Check the actual deliverables as well as scalar results. This catches a
// stale HTML page, bibliography, source index or match table after edits.
func TestFrozenOutputs(t *testing.T) {
	r := catalog()
	for name, b := range outputs(r) {
		if !bytes.Equal(read(name), b) {
			t.Errorf("请重新生成 %s", name)
		}
	}
	page := string(render(r))
	if strings.Contains(page, "#ZgotmplZ") {
		t.Error("不安全或损坏的模板链接")
	}
	for _, group := range [][][]row{r.Papers, r.Projects} {
		for _, chunk := range group {
			for _, item := range chunk {
				if strings.Count(page, `id="`+item["id"]+`"`) != 1 {
					t.Errorf("证据卡缺失或重复 %s", item["id"])
				}
				for _, key := range []string{"sources", "license_url", "url"} {
					for _, u := range strings.Fields(item[key]) {
						if !strings.Contains(page, `href="`+u+`"`) {
							t.Errorf("原文链接缺失 %s", item["id"])
						}
					}
				}
			}
		}
	}
}
func TestFingerprintChange(t *testing.T) {
	dir := t.TempDir()
	name := "sample"
	if err := os.WriteFile(filepath.Join(dir, name), []byte("a"), 0600); err != nil {
		t.Fatal(err)
	}
	hash := "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
	if got := string(verifyFile(dir, name, hash)); got != "a" {
		t.Fatal(got)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte("b"), 0600); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("应发现原件已变更")
		}
	}()
	verifyFile(dir, name, hash)
}
