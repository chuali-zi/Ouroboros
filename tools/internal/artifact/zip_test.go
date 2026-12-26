package artifact

import (
	"archive/zip"
	"bytes"
	"io"
	"testing"
)

func TestPackStable(t *testing.T) {
	input := []File{{"program", []byte("example"), 0755}, {"说明.md", []byte("测试"), 0644}}
	a, err := Pack(input)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Pack(input)
	if err != nil || !bytes.Equal(a, b) {
		t.Fatal("output changed")
	}
	r, err := zip.NewReader(bytes.NewReader(a), int64(len(a)))
	if err != nil || len(r.File) != len(input) {
		t.Fatal("zip", err)
	}
	for i, z := range r.File {
		f, e := z.Open()
		if e != nil {
			t.Fatal(e)
		}
		data, e := io.ReadAll(f)
		f.Close()
		if e != nil || !bytes.Equal(data, input[i].Data) || z.Mode().Perm() != input[i].Mode || z.Name != input[i].Name {
			t.Fatal("incorrect file", i)
		}
	}

}

func TestNoAmbiguousPaths(t *testing.T) {
	for _, path := range []string{"", "..", "/abs", "doc/../data", "a//b", "a/b/", "C:/tests", "a\\b", "DOCS/A.md", "docs/a.md", "a\x00b"} {
		if _, e := Pack([]File{Regular("docs/a.md", nil), Regular(path, nil)}); e == nil {
			t.Errorf("accepted %q", path)
		}
	}
}
