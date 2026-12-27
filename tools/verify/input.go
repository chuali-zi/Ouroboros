package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"slices"
)

// The manifest detects changes to preregistered instructions and input bytes
// that may not change an observed choice. Derive paths from the fixed scopes,
// never use filenames supplied by a manifest to read arbitrary files.
func checkInputs(lab fs.FS) error {
	const manifest = "fixtures/SHA256SUMS"
	want, e := fs.ReadFile(lab, manifest)
	if e != nil {
		return e
	}
	files := []string{"internal/filing/forms.csv", "scenarios/archive-deep.json", "scenarios/archive-one.json", "scenarios/archive-three.json"}
	for _, scope := range []string{"docs/*-protocol.md", "fixtures/*-v1.txt", "fixtures/workshop-v*.json"} {
		paths, e := fs.Glob(lab, scope)
		if e != nil {
			return e
		}
		if len(paths) == 0 {
			return fmt.Errorf("missing experiment inputs for %s", scope)
		}
		files = append(files, paths...)
	}
	slices.Sort(files)
	var actual bytes.Buffer
	for _, file := range files {
		content, e := fs.ReadFile(lab, file)
		if e != nil {
			return e
		}
		fmt.Fprintf(&actual, "%x  %s\n", sha256.Sum256(content), file)
	}
	return same(manifest, actual.Bytes(), want)
}
