package renewio

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestZipRoundtrip(t *testing.T) {
	for n := 1; n <= 8; n++ {
		files := example(n)
		if n == 8 {
			for name := range files {
				files[name] = bytes.Repeat([]byte{0, 255}, 16<<10)
			}
		}
		raw, err := Pack(files)
		if err != nil || len(raw) > 600<<10 {
			t.Fatal("size or pack error", n)
		}
		check, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil || len(check.File) != len(files) {
			t.Fatal("archive shape")
		}
		other := Files{}
		var ordered []string
		for _, e := range check.File {
			if e.Mode() != 0600 || e.Method != zip.Store || !e.Modified.Equal(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)) {
				t.Fatal("nonconstant ZIP metadata")
			}
			ordered = append(ordered, e.Name)
		}
		if !slices.IsSorted(ordered) {
			t.Fatal("entry order")
		}
		slices.Reverse(ordered)
		for _, name := range ordered {
			other[name] = files[name]
		}
		again, err := Pack(other)
		if err != nil || !bytes.Equal(raw, again) {
			t.Fatal("map order affected ZIP")
		}
		got, err := Unpack(raw)
		if err != nil || !reflect.DeepEqual(got, files) {
			t.Fatal("roundtrip", n, err)
		}
		// One shared byte-level reference for native and js/wasm tests.
		const reference = "e9e4d9ab2f020b183f4860e09378a365c0e2303770f67e3cd14abd438d8666f7"
		if n == 2 && fmt.Sprintf("%x", sha256.Sum256(raw)) != reference {
			t.Fatal("reference archive bytes changed")
		}
		clear(raw)
		if !reflect.DeepEqual(got, files) {
			t.Fatal("archive backing storage escaped")
		}
	}
}

type member struct {
	name string
	mode os.FileMode
	body []byte
}

func compressed(t *testing.T, items []member) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, part := range items {
		h := &zip.FileHeader{Name: part.name, Method: zip.Deflate}
		h.SetMode(part.mode)
		h.Modified = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
		dst, err := w.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = dst.Write(part.body); err != nil {
			t.Fatal(err)
		}
	}
	if w.Close() != nil {
		t.Fatal("synthetic zip close")
	}
	return buf.Bytes()
}

func TestZipLegacyDeflate(t *testing.T) {
	// Previously released multi-flow archives use index first, scenario
	// before review, regular mode 0644 and the DEFLATE method.
	files := example(2)
	var parts []member
	for _, name := range []string{"index.json", "flow-01/scenario.json", "flow-01/review.json", "flow-02/scenario.json", "flow-02/review.json"} {
		parts = append(parts, member{name, 0644, files[name]})
	}
	got, err := Unpack(compressed(t, parts))
	if err != nil || !reflect.DeepEqual(files, got) {
		t.Fatal("legacy archive rejected")
	}
}

func TestZipRejectsNonMembers(t *testing.T) {
	fail := func(raw []byte) {
		t.Helper()
		if f, err := Unpack(raw); err != errZip || f != nil {
			t.Fatal("invalid ZIP accepted or diagnostic changed")
		}
	}
	first := member{"scenario.json", 0600, []byte("private-value")}
	second := member{"review.json", 0600, []byte("review")}
	for _, wrong := range []string{"scenario.json", "../review.json", "/review.json", "./review.json", "dir/review.json",
		"private-source", "Review.json", `flow-01\review.json`, "review.json/", "index.json", "review.json\x00"} {
		m := second
		m.name = wrong
		if wrong == "review.json/" {
			m.body = nil
		}
		fail(compressed(t, []member{first, m}))
	}
	for _, mode := range []os.FileMode{os.ModeSymlink, os.ModeDevice, os.ModeDevice | os.ModeCharDevice, os.ModeNamedPipe, os.ModeSocket, os.ModeDir} {
		m := second
		m.mode = mode | 0600
		fail(compressed(t, []member{first, m}))
	}
	for _, count := range []int{0, (32 << 10) + 1} {
		m := second
		m.body = bytes.Repeat([]byte("z"), count)
		fail(compressed(t, []member{first, m}))
	}
	many := []member{{"index.json", 0600, []byte("index")}}
	for i := 1; i <= 9; i++ {
		for _, part := range []member{first, second} {
			part.name = fmt.Sprintf("flow-%02d/%s", i, part.name)
			many = append(many, part)
		}
	}
	fail(compressed(t, many))
	fail(compressed(t, many[:3]))
	fail(nil)
	fail([]byte("private-input"))
	raw, err := Pack(example(1))
	if err != nil {
		t.Fatal(err)
	}
	fail(raw[:len(raw)-1])
	fail(append(bytes.Clone(raw), make([]byte, (600<<10)+1-len(raw))...))
	r, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	offset, err := r.File[1].DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	raw[offset] ^= 1
	fail(raw)
}
