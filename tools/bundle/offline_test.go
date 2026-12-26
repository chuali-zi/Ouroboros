package main

import (
	"archive/zip"
	"bytes"
	"io"
	"testing"

	"github.com/chuali-zi/Ouroboros/tools/internal/artifact"
)

func TestOfflineArchiveChecksums(t *testing.T) {
	x := artifact.Regular("Ouroboros.html", []byte("trial"))
	y := artifact.Regular("config/test.json", []byte("{}"))
	b, err := packWithChecks([]artifact.File{x, y})
	if err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(r.File) != 3 || r.File[2].Name != "SHA256SUMS" {
		t.Fatalf("missing checksums %v", err)
	}
	f, err := r.File[2].Open()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(f)
	if err != nil || f.Close() != nil || string(raw) != checksum(x.Data)+"  "+x.Name+"\n"+checksum(y.Data)+"  "+y.Name+"\n" {
		t.Fatal("invalid checksums")
	}
	for _, bad := range [][]artifact.File{nil, {x, x}, {x, artifact.Regular("sha256sums", []byte("bad"))}, {artifact.Regular("in\nvalid", []byte("bad"))}, {artifact.Regular("empty", nil)}} {
		if _, e := packWithChecks(bad); e == nil {
			t.Fatal("invalid files packaged")
		}
	}
}
