package renewio

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func example(n int) Files {
	files := Files{}
	if n > 1 {
		// Container logic must never take a path from this payload.
		files["index.json"] = []byte("{\"directory\":\"unused-synthetic-label\"}\n")
	}
	for i := 1; i <= n; i++ {
		var prefix string
		if n > 1 {
			prefix = fmt.Sprintf("flow-%02d/", i)
		}
		files[prefix+"review.json"] = []byte{byte(i)}
		files[prefix+"scenario.json"] = []byte(fmt.Sprintf("{\"sample\":%d}\n", i))
	}
	return files
}

func TestDirectoryBatches(t *testing.T) {
	parent := t.TempDir()
	for n := 1; n <= 8; n++ {
		dir := filepath.Join(parent, fmt.Sprintf("batch-%d", n))
		f := example(n)
		if n == 8 {
			f["index.json"] = bytes.Repeat([]byte{'a'}, 32<<10)
		}
		if err := Write(dir, f); err != nil {
			t.Fatal(n, err)
		}
		if err := Write(dir, example(1)); err != errWrite {
			t.Fatal("overwrote existing batch")
		}
		got, err := Read(dir)
		if err != nil || !reflect.DeepEqual(got, f) {
			t.Fatal("roundtrip", n, err)
		}
		if runtime.GOOS != "windows" {
			if err := filepath.WalkDir(dir, func(_ string, item os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				info, err := item.Info()
				if err != nil {
					return err
				}
				if info.Mode().Perm()&0077 != 0 {
					t.Fatal("public permissions")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := Write(filepath.Join(parent, "missing", "new"), example(1)); err != errWrite {
		t.Fatal("created parent")
	}
}

func TestRejectIncompleteBatch(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-synthetic-target")
	cases := []Files{nil, {}, example(9), {"index.json": []byte{'x'}}}
	for _, modify := range []func(Files){
		func(f Files) { delete(f, "index.json") },
		func(f Files) { delete(f, "flow-02/review.json") },
		func(f Files) { f["flow-01/review.json"] = nil },
		func(f Files) { f["index.json"] = make([]byte, (32<<10)+1) },
		func(f Files) {
			f["flow-03/scenario.json"] = f["flow-02/scenario.json"]
			delete(f, "flow-02/scenario.json")
		},
		func(f Files) { f["../outside"] = f["index.json"]; delete(f, "index.json") },
		func(f Files) { f["review.json"] = []byte("unused-private-value") },
	} {
		f := example(2)
		modify(f)
		cases = append(cases, f)
	}
	one := example(1)
	one["index.json"] = []byte("x")
	cases = append(cases, one)
	for i, f := range cases {
		if err := Write(dir, f); err != errWrite {
			t.Fatal("invalid directory layout", i)
		}
		if b, err := Pack(f); err != errBatch || b != nil {
			t.Fatal("invalid archive layout", i)
		}
		if _, err := os.Lstat(dir); !os.IsNotExist(err) {
			t.Fatal("partially written batch", i)
		}
	}
}

func TestDirectoryChecksWholeShape(t *testing.T) {
	for label, change := range map[string]func(string) error{
		"root extra": func(d string) error { return os.WriteFile(filepath.Join(d, ".unrelated"), nil, 0600) },
		"leaf extra": func(d string) error { return os.WriteFile(filepath.Join(d, "flow-01", "unknown"), nil, 0600) },
		"missing":    func(d string) error { return os.Remove(filepath.Join(d, "index.json")) },
		"gap":        func(d string) error { return os.Rename(filepath.Join(d, "flow-02"), filepath.Join(d, "flow-03")) },
		"empty":      func(d string) error { return os.Truncate(filepath.Join(d, "index.json"), 0) },
		"oversize":   func(d string) error { return os.Truncate(filepath.Join(d, "flow-01", "review.json"), (32<<10)+1) },
		"directory as file": func(d string) error {
			p := filepath.Join(d, "flow-01", "scenario.json")
			if err := os.Remove(p); err != nil {
				return err
			}
			return os.Mkdir(p, 0700)
		},
	} {
		t.Run(label, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "private-source")
			if Write(dir, example(2)) != nil || change(dir) != nil {
				t.Fatal("setup")
			}
			if f, err := Read(dir); f != nil || err != errBatch {
				t.Fatal("accepted malformed directory")
			}
		})
	}
}

func TestDirectoryRejectsLinks(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "original")
	if err := Write(dir, example(2)); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "alias")
	if os.Symlink(dir, link) != nil {
		t.Skip("symbolic links unavailable")
	}
	for _, p := range []string{link, link + string(os.PathSeparator), link + string(os.PathSeparator) + "."} {
		if f, err := Read(p); err != errBatch || f != nil {
			t.Fatal("root link")
		}
	}
	if Write(link, example(1)) != errWrite || Write(filepath.Join(link, "new"), example(1)) != errWrite {
		t.Fatal("wrote through symlink")
	}
	for _, name := range []string{"flow-02", "flow-01/scenario.json", "index.json"} {
		dst := filepath.Join(dir, filepath.FromSlash(name))
		saved := filepath.Join(parent, "saved")
		if os.Rename(dst, saved) != nil || os.Symlink(saved, dst) != nil {
			t.Fatal("setting up link")
		}
		if f, err := Read(dir); err != errBatch || f != nil {
			t.Fatal("followed batch member link")
		}
		if os.Remove(dst) != nil || os.Rename(saved, dst) != nil {
			t.Fatal("restoring member")
		}
	}
	if f, err := Read(dir); err != nil || !reflect.DeepEqual(f, example(2)) {
		t.Fatal("original changed")
	}
}

func TestRollbackPreservesUnrelatedItems(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "new")
	if err := Write(dir, example(1)); err != nil {
		t.Fatal(err)
	}
	a, b := filepath.Join(dir, "review.json"), filepath.Join(dir, "scenario.json")
	var items []owned
	for _, p := range []string{dir, a, b} {
		info, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, owned{p, info})
	}
	if os.Rename(b, filepath.Join(root, "moved")) != nil || os.WriteFile(b, []byte("replacement"), 0600) != nil ||
		os.WriteFile(filepath.Join(dir, "extra"), []byte("unrelated"), 0600) != nil {
		t.Fatal("setup")
	}
	rollback(items)
	if _, err := os.Lstat(a); !os.IsNotExist(err) {
		t.Fatal("owned item left behind")
	}
	for name, text := range map[string]string{"scenario.json": "replacement", "extra": "unrelated"} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(got) != text {
			t.Fatal("removed unrelated item")
		}
	}
}
