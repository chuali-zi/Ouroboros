package renewio

import (
	"io"
	"os"
	"path/filepath"
	"slices"
)

// Directory operations require a local, caller-controlled parent hierarchy
// and a stable tree. Go 1.22's portable path operations cannot lock ancestors
// against concurrent rename or replacement. Check the immediate parent and
// every batch member without following a final symlink.
func location(name string) (string, bool) {
	if name == "" {
		return "", false
	}
	dir := filepath.Clean(name)
	info, err := os.Lstat(filepath.Dir(dir))
	return dir, err == nil && info.Mode().Type() == os.ModeDir
}

func openMember(path string, dir bool) (*os.File, int64) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, 0
	}
	if dir {
		if before.Mode().Type() != os.ModeDir {
			return nil, 0
		}
	} else if !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > maxPart {
		return nil, 0
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() {
		_ = f.Close()
		return nil, 0
	}
	return f, after.Size()
}

func listing(path string, limit int) []string {
	f, _ := openMember(path, true)
	if f == nil {
		return nil
	}
	defer f.Close()
	// Bound the enumeration itself, even if this is an unrelated directory.
	names, err := f.Readdirnames(limit + 1)
	if err != nil || len(names) > limit {
		return nil
	}
	if _, err = f.Readdirnames(1); err != io.EOF {
		return nil
	}
	slices.Sort(names)
	return names
}

// Read accepts an exact single or multi-flow directory under a controlled
// parent. It never uses the contents of the index to locate files.
func Read(dir string) (Files, error) {
	root, ok := location(dir)
	if !ok {
		return nil, errBatch
	}
	entries := listing(root, maxFlows+1)
	count := 2
	if len(entries) != 2 {
		count = 2*len(entries) - 1
	}
	dirs, names := layout(count)
	expected := names
	if len(dirs) > 0 {
		expected = append(dirs, index)
	}
	if names == nil || !slices.Equal(entries, expected) {
		return nil, errBatch
	}
	for _, sub := range dirs {
		if !slices.Equal(listing(filepath.Join(root, sub), len(pair)), pair) {
			return nil, errBatch
		}
	}
	files := make(Files, len(names))
	for _, name := range names {
		f, size := openMember(filepath.Join(root, filepath.FromSlash(name)), false)
		if f == nil {
			return nil, errBatch
		}
		raw, err := io.ReadAll(io.LimitReader(f, maxPart+1))
		if closeErr := f.Close(); err != nil || closeErr != nil || int64(len(raw)) != size {
			return nil, errBatch
		}
		files[name] = raw
	}
	return files, nil
}

type owned struct {
	path string
	info os.FileInfo
}

// Use individual removals in reverse creation order. Leave replaced items,
// unrelated files and non-empty directories alone.
func rollback(created []owned) {
	for i := len(created) - 1; i >= 0; i-- {
		item := created[i]
		if now, err := os.Lstat(item.path); err == nil && os.SameFile(item.info, now) {
			_ = os.Remove(item.path)
		}
	}
}

// Write creates an entirely new private batch under a controlled parent.
// It never merges with an existing directory. Contents are transported as-is.
func Write(dir string, files Files) error {
	dirs, names := files.checked()
	if names == nil {
		return errWrite
	}
	root, ok := location(dir)
	if !ok {
		return errWrite
	}
	var created []owned
	done := false
	defer func() {
		if !done {
			rollback(created)
		}
	}()
	mkdir := func(path string) bool {
		if os.Mkdir(path, 0700) != nil {
			return false
		}
		info, err := os.Lstat(path)
		if err != nil || info.Mode().Type() != os.ModeDir {
			return false
		}
		created = append(created, owned{path, info})
		return true
	}
	if !mkdir(root) {
		return errWrite
	}
	for _, sub := range dirs {
		if !mkdir(filepath.Join(root, sub)) {
			return errWrite
		}
	}
	for _, name := range names {
		path := filepath.Join(root, filepath.FromSlash(name))
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return errWrite
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			_ = f.Close()
			return errWrite
		}
		created = append(created, owned{path, info})
		n, err := f.Write(files[name])
		if closeErr := f.Close(); err != nil || closeErr != nil || n != len(files[name]) {
			return errWrite
		}
	}
	done = true
	return nil
}
