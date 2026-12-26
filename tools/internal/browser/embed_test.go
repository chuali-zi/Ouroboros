package browser

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWritesAreNewFilesOnly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "trial.html")
	if err := WriteNew(p, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := WriteNew(p, []byte("second")); err == nil {
		t.Fatal("overwrote a file")
	}
	b, err := os.ReadFile(p)
	if err != nil || string(b) != "first" {
		t.Fatal("modified a file", err)
	}
}
