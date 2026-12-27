package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
)

// Compute all outputs before writing one. Opaque, generated directory names
// contain neither the source path nor any employer or employee identifier.
func grouped(all []adapt.Template, variant int, dest string, preview bool, out io.Writer) error {
	if dest == "-" && !preview {
		return adapt.ErrMultiple
	}
	list, e := adapt.Assemble(all, variant)
	if e != nil {
		return e
	}
	b := list.Index
	if preview {
		if _, e = out.Write(b); e != nil {
			return errWrite
		}
		return nil
	}
	if os.Mkdir(dest, 0700) != nil {
		return errWrite
	}
	var paths []string
	done := false
	defer func() {
		if !done {
			for i := len(paths) - 1; i >= 0; i-- {
				_ = os.Remove(paths[i])
			}
			_ = os.Remove(dest)
		}
	}()
	for i, x := range list.Profiles {
		child := filepath.Join(dest, list.Flows[i].Directory)
		if e = save(child, x, list.Reviews[i]); e != nil {
			return e
		}
		paths = append(paths, child, filepath.Join(child, "scenario.json"), filepath.Join(child, "review.json"))
	}
	path := filepath.Join(dest, "index.json")
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return errWrite
	}
	paths = append(paths, path)
	_, e = f.Write(b)
	if errors.Join(e, f.Close()) != nil {
		return errWrite
	}
	done = true
	if _, e = fmt.Fprintf(out, "已分别生成 %d 条流程。查看 index.json 选择对应的合成场景。\n", len(list.Flows)); e != nil {
		return errWrite
	}
	return nil
}
