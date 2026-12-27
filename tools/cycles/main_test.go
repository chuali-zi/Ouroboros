package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/tools/recap/evidence"
)

func TestCLI(t *testing.T) {
	dir := t.TempDir()
	examples, e := samples()
	if e != nil {
		t.Fatal(e)
	}
	file := func(name string, raw []byte) string {
		path := filepath.Join(dir, name)
		if e := os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
		return path
	}
	rules := file("settings.json", config.Workshop)
	full := file("private.json", examples[0])
	short := file("cut.json", examples[1])
	for _, tc := range []struct{ snap, rule, out, contains string }{
		{full, "", "", "共派出 3 张"}, {full, rules, "", "仅打开 0 张"}, {short, rules, "", "2 个缺少开头"},
		{rules, full, "", ""}, {full, rules, "conflict", ""}, {"", rules, "", ""},
		{full, "missing", "", ""}, {full, file("wrong", []byte("{}")), "", ""},
		{file("too-big", make([]byte, evidence.MaxSize+1)), "", "", ""},
	} {
		var out bytes.Buffer
		err := run(tc.snap, tc.rule, tc.out, &out)
		if tc.contains == "" {
			if err == nil || out.Len() != 0 || strings.Contains(err.Error(), dir) {
				t.Fatal(tc, err)
			}
		} else if err != nil || !strings.Contains(out.String(), tc.contains) || strings.Contains(out.String(), dir) {
			t.Fatal(tc, err, out.String())
		}
	}
}
