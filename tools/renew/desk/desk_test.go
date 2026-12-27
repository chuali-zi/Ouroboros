package desk

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"testing/fstest"

	"github.com/chuali-zi/Ouroboros/internal/renewio"
)

func TestBindings(t *testing.T) {
	data, e := Load(os.DirFS("../../../examples"))
	if e != nil {
		t.Fatal(e)
	}
	d, e := New(data)
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		key, mode, want string
		v               int
	}{
		{"match", "demo", "same", 0}, {"missing", "demo", "review", 0},
		{"match", "demo", "variant", 2}, {"routes", "demo", "review", 2},
		{"time", "none", "initial", 0}, {"sequence", "none", "initial", 0},
		{"time", "demo", "review", 0}, {"match", "none", "initial", 0},
	} {
		r, e := d.Compare(tc.mode, nil, tc.key, nil, tc.v, false)
		if e != nil || r.Status != tc.want || r.Exportable != (len(d.ZIP()) != 0) {
			t.Fatal(tc, r, e)
		}
	}
	z := d.ZIP()
	if _, e = renewio.Unpack(z); e != nil {
		t.Fatal(e)
	}
	r, e := d.Compare("zip", z, "upload", data[0], 0, false)
	if e != nil || r.Status != "same" || !bytes.Equal(d.ZIP(), z) {
		t.Fatal(e, r)
	}
	z[0]++
	if bytes.Equal(z, d.ZIP()) {
		t.Fatal("download not copied")
	}
	d.Clear()
	if len(d.ZIP()) != 0 {
		t.Fatal("stale")
	}
	for _, tc := range []struct {
		mode, key string
		old, raw  []byte
	}{
		{"demo", "mixed", nil, nil}, {"demo", "missing", []byte("old"), nil},
		{"zip", "match", nil, nil}, {"none", "none", nil, nil},
		{"unknown", "time", nil, nil}, {"none", "match", nil, []byte("input")},
		{"none", "upload", nil, nil}, {"zip", "upload", []byte("bad"), data[0]},
		{"demo", "upload", nil, make([]byte, 1<<20+1)},
	} {
		if _, e = d.Compare("demo", nil, "match", nil, 1, false); e != nil || len(d.ZIP()) == 0 {
			t.Fatal("preset lost")
		}
		if _, e = d.Compare(tc.mode, tc.old, tc.key, tc.raw, 0, false); e == nil || len(d.ZIP()) > 0 {
			t.Fatal("invalid selection retained download", tc.key)
		}
	}
}

func TestPinnedExamples(t *testing.T) {
	fs := fstest.MapFS{}
	data, e := Load(os.DirFS("../../../examples"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = New(nil); !errors.Is(e, ErrExamples) {
		t.Fatal("empty accepted")
	}
	if _, e = Load(fs); !errors.Is(e, ErrExamples) {
		t.Fatal("missing accepted")
	}
	for i, x := range files {
		fs[x.name] = &fstest.MapFile{Data: data[i]}
	}
	for i, x := range files {
		data[i][0]++
		if _, e = New(data); !errors.Is(e, ErrExamples) {
			t.Fatal(x.key)
		}
		if _, e = Load(fs); !errors.Is(e, ErrExamples) {
			t.Fatal(x.key)
		}
		data[i][0]--
	}
	var nilDesk *Desk
	if _, e = nilDesk.Compare("none", nil, "time", nil, 1, false); e == nil || len(nilDesk.ZIP()) != 0 {
		t.Fatal("uninitialized")
	}
}
