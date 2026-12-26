// Package artifact assembles reproducible release ZIPs for local tools.
package artifact

import (
	"archive/zip"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"strings"
	"time"
)

// File is a regular file at a fixed relative path in a release.
type File struct {
	Name string
	Data []byte
	Mode os.FileMode
}

func Regular(name string, data []byte) File {
	return File{Name: name, Data: data, Mode: 0644}
}

// Pack preserves the caller's ordering, permissions and bytes with a fixed timestamp.
func Pack(files []File) ([]byte, error) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	seen := map[string]bool{}
	for _, f := range files {
		key := strings.ToLower(f.Name)
		if !fs.ValidPath(f.Name) || f.Name == "." || strings.ContainsAny(f.Name, ":\\\x00") || !f.Mode.IsRegular() || seen[key] {
			return nil, errors.New("invalid or duplicate archive entry")
		}
		seen[key] = true
		h := &zip.FileHeader{Name: f.Name, Method: zip.Deflate}
		h.SetMode(f.Mode)
		h.Modified = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
		dst, e := w.CreateHeader(h)
		if e != nil {
			return nil, e
		}
		if _, e = dst.Write(f.Data); e != nil {
			return nil, e
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
