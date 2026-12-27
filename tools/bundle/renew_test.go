package main

import (
	"bytes"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"

	"github.com/chuali-zi/Ouroboros/internal/renew"
	"github.com/chuali-zi/Ouroboros/internal/renewio"
)

func TestFittedSubsetAndBaseline(t *testing.T) {
	disk := os.DirFS("../..")
	examples, e := renewalExamples(disk)
	if e != nil || len(examples) != 9 {
		t.Fatal(e)
	}
	base, e := renewio.Unpack(examples[0].Data)
	if e != nil {
		t.Fatal(e)
	}
	for _, file := range examples[1:] {
		orig, e := fs.ReadFile(disk, file.Name)
		if e != nil || !bytes.Equal(orig, file.Data) {
			t.Fatal(file.Name)
		}
	}
	result, out, e := renew.Run(examples[1].Data, base, renew.Options{})
	if e != nil || out != nil || result.Status != "review" || result.Matches[0].Verdict != "missing" || result.Matches[1].From != 2 || result.Matches[1].To != 1 {
		t.Fatal(e)
	}
	root := fstest.MapFS{}
	for _, name := range []string{"examples/adapt/mine-branches.csv", "examples/adapt/mine-loads.csv", "examples/adapt/mixed-fields.json", examples[1].Name, examples[2].Name, examples[3].Name, examples[4].Name, examples[5].Name, examples[6].Name, examples[7].Name, examples[8].Name} {
		raw, e := fs.ReadFile(disk, name)
		if e != nil {
			t.Fatal(e)
		}
		root[name] = &fstest.MapFile{Data: raw}
	}
	root["examples/renew/mine-baseline.zip"] = &fstest.MapFile{Data: []byte("not an approved export")}
	got, e := renewalExamples(root)
	if e != nil || !bytes.Equal(got[0].Data, examples[0].Data) {
		t.Fatal("reused a prebuilt local archive", e)
	}
	for name, record := range root {
		if name == examples[0].Name {
			continue
		}
		record.Data[0]++
		if out, e := renewalExamples(root); e == nil || out != nil {
			t.Fatal("changed preset accepted", name)
		}
		record.Data[0]--
	}
}
