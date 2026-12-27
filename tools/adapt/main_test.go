package main

import (
	"os"
	"testing"
	"testing/fstest"
)

func TestRefuseModifiedFixture(t *testing.T) {
	all, e := inputs(os.DirFS("../../examples/adapt"))
	if e != nil || len(all) != 8 {
		t.Fatal(e)
	}
	bad := fstest.MapFS{}
	for i, f := range public {
		bad[f.file] = &fstest.MapFile{Data: all[i]}
	}
	for i, f := range public {
		bad[f.file].Data = append(all[i], []byte("PRIVATE")...)
		if v, e := inputs(bad); e == nil || v != nil {
			t.Fatal("accepted local file", i)
		}
		bad[f.file].Data = all[i]
	}
}
