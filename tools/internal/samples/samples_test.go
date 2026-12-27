package samples

import (
	"os"
	"testing"
	"testing/fstest"
)

func TestRefuseModifiedFixture(t *testing.T) {
	all, e := Load(os.DirFS("../../../examples/adapt"))
	if e != nil || len(all) != 9 {
		t.Fatal(e)
	}
	bad := fstest.MapFS{}
	for i, f := range public {
		bad[f.file] = &fstest.MapFile{Data: all[i].Data}
	}
	for i, f := range public {
		bad[f.file].Data = append(all[i].Data, []byte("PRIVATE")...)
		if v, e := Load(bad); e == nil || v != nil {
			t.Fatal("accepted local file", i)
		}
		bad[f.file].Data = all[i].Data
	}
}
