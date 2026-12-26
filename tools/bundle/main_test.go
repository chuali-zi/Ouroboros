package main

import (
	"archive/zip"
	"bytes"
	"io"
	"testing"
)

func TestPackStable(t *testing.T) {
	input := []file{{"program", []byte("example"), 0755}, {"说明.md", []byte("测试"), 0644}}
	a, err := pack(input)
	if err != nil {
		t.Fatal(err)
	}
	b, err := pack(input)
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
		if e != nil || !bytes.Equal(data, input[i].data) || z.Mode().Perm() != input[i].mode || z.Name != input[i].name {
			t.Fatal("incorrect file", i)
		}
	}
	if executable("windows-arm64") != "ouroboros.exe" || executable("darwin-arm64") != "ouroboros" {
		t.Fatal("executable name")
	}
}
