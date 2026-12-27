package renewio

import (
	"archive/zip"
	"bytes"
	"hash/crc32"
	"io"
	"time"
)

// Pack writes only the canonical batch members. Store keeps identical bytes
// across native and WebAssembly builds independently of compressor changes.
// Even 17 full members need only 544 KiB before ZIP framing.
func Pack(files Files) ([]byte, error) {
	_, names := files.checked()
	if names == nil {
		return nil, errBatch
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		h := &zip.FileHeader{Name: name, Method: zip.Store, Modified: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)}
		h.SetMode(0600)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return nil, errZip
		}
		if n, err := w.Write(files[name]); err != nil || n != len(files[name]) {
			return nil, errZip
		}
	}
	if zw.Close() != nil || buf.Len() > maxZip {
		return nil, errZip
	}
	return buf.Bytes(), nil
}

func regular(f *zip.File) bool {
	// Check DOS volume, directory, device and reparse attributes as well
	// as Unix file types, even if the creator platform was unspecified.
	const nonFile = 0x08 | 0x10 | 0x40 | 0x400
	kind := (f.ExternalAttrs >> 16) & 0170000
	if !f.Mode().IsRegular() || f.ExternalAttrs&nonFile != 0 || (kind != 0 && kind != 0100000) {
		return false
	}
	// Optional compression level, data descriptor and UTF-8 name flags.
	const supported = 0x0006 | 0x0008 | 0x0800
	return f.Flags&^supported == 0 && (f.Method == zip.Store || f.Method == zip.Deflate)
}

// Unpack reads a bounded archive in memory. The fixed layout and per-file
// cap bound total expansion to 17 * 32 KiB. No entry is extracted to disk.
func Unpack(data []byte) (Files, error) {
	if len(data) == 0 || len(data) > maxZip {
		return nil, errZip
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, errZip
	}
	_, names := layout(len(zr.File))
	if names == nil {
		return nil, errZip
	}
	members := make(map[string]*zip.File, len(names))
	for _, f := range zr.File {
		if members[f.Name] != nil || !regular(f) || f.UncompressedSize64 < 1 || f.UncompressedSize64 > maxPart ||
			f.CompressedSize64 < 1 || f.CompressedSize64 > uint64(len(data)) {
			return nil, errZip
		}
		members[f.Name] = f
	}
	files := make(Files, len(names))
	for _, name := range names {
		f := members[name]
		if f == nil {
			return nil, errZip
		}
		r, err := f.Open()
		if err != nil {
			return nil, errZip
		}
		body, err := io.ReadAll(io.LimitReader(r, maxPart+1))
		if closeErr := r.Close(); err != nil || closeErr != nil || uint64(len(body)) != f.UncompressedSize64 ||
			crc32.ChecksumIEEE(body) != f.CRC32 {
			return nil, errZip
		}
		files[name] = body
	}
	return files, nil
}
