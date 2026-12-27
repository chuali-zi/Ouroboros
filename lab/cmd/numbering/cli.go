package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	siteStop   = "站点冲突"
	sectorStop = "行业冲突"
	groupStop  = "分组不可靠"
	small      = "少量附件"
	large      = "较多附件"
)

type view struct {
	code, steps, objects, load string
	learned                    bool
}

type result struct {
	stop, signature string
	flows           []view
	warning         bool
}

type runner struct {
	executable, root string
	calls            int
}

func sum(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func (r *runner) call(ctx context.Context, input []byte) (result, error) {
	var res result
	r.calls++
	dir := filepath.Join(r.root, fmt.Sprint(r.calls))
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, r.executable, "-input", "-", "-out", dir)
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if c.Err() != nil {
		return res, c.Err()
	}
	files := map[string][]byte{}
	if err != nil {
		var status *exec.ExitError
		if !errors.As(err, &status) || status.ExitCode() != 1 {
			return res, err
		}
		if _, e := os.Lstat(dir); !os.IsNotExist(e) || stdout.Len() != 0 {
			return res, errors.New("unexpected output after refusal")
		}
	} else {
		err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, e error) error {
			if e != nil || d.IsDir() {
				return e
			}
			if !d.Type().IsRegular() {
				return errors.New("unexpected output type")
			}
			rel, e := filepath.Rel(dir, path)
			if e != nil {
				return e
			}
			b, e := os.ReadFile(path)
			if e == nil {
				files[filepath.ToSlash(rel)] = b
			}
			return e
		})
		if err != nil {
			return res, err
		}
	}
	return inspect(stdout.Bytes(), stderr.Bytes(), files)
}

type indexRow struct {
	Directory        string
	Index            int
	Steps, Equipment []string
	ID               string `json:"scenario_id"`
}

func inspect(stdout, stderr []byte, files map[string][]byte) (result, error) {
	var x result
	bad := errors.New("unexpected adapter response")
	// Hash both streams and the sorted, relative file names and contents.
	// The invocation uses identical flags for all three input conditions.
	parts := [][]byte{stdout, stderr}
	var names []string
	for k := range files {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, k := range names {
		parts = append(parts, []byte(k), files[k])
	}
	blob := bytes.Join(parts, []byte{0})
	if bytes.Contains(blob, []byte("FT-")) {
		return x, errors.New("synthetic input marker in output")
	}
	x.signature = sum(blob)
	if len(files) == 0 {
		if len(stdout) != 0 {
			return x, bad
		}
		switch {
		case bytes.HasPrefix(stderr, []byte("同一工单编号下的站点信息不一致")):
			x.stop = siteStop
		case bytes.HasPrefix(stderr, []byte("出现多个行业的证据")):
			x.stop = sectorStop
		case bytes.HasPrefix(stderr, []byte("完整流程的支持不足或分支过多")):
			x.stop = groupStop
		default:
			return x, bad
		}
		return x, nil
	}
	if len(stderr) != 0 || len(stdout) == 0 {
		return x, bad
	}
	var ix struct{ Flows []indexRow }
	if b, ok := files["index.json"]; ok {
		if json.Unmarshal(b, &ix) != nil || len(ix.Flows) < 2 || len(files) != 1+2*len(ix.Flows) {
			return x, bad
		}
	} else if len(files) != 2 {
		return x, bad
	}

	for i := 0; i < max(1, len(ix.Flows)); i++ {
		d := ""
		if len(ix.Flows) > 0 {
			d = fmt.Sprintf("flow-%02d/", i+1)
		}
		b := files[d+"scenario.json"]
		var p struct {
			Version   string
			Lines     []string
			Stages    []struct{ Title string }
			Inventory struct {
				Max int `json:"max_pending"`
				Per int `json:"per_check"`
			}
		}
		var v struct {
			ID                  string   `json:"scenario_id"`
			Notes               []string `json:"review_notes"`
			Code, Process, Load string
		}
		if json.Unmarshal(b, &p) != nil || json.Unmarshal(files[d+"review.json"], &v) != nil ||
			v.ID != sum(b)[:16] || p.Version != "fit-"+v.Code+"-v1" || len(p.Stages) < 3 {
			return x, bad
		}
		if v.Load == small && (p.Inventory.Max != 4 || p.Inventory.Per != 1) || v.Load == large && (p.Inventory.Max != 12 || p.Inventory.Per != 2) {
			return x, bad
		}
		var labels, steps []string
		for _, s := range p.Stages {
			steps = append(steps, s.Title)
		}
		for _, s := range p.Lines {
			if root, ok := strings.CutSuffix(s, " · 甲组"); ok {
				labels = append(labels, root)
			}
		}
		if len(labels) > 0 {
			if len(p.Lines) != len(labels)*2 {
				return x, bad
			}
			for j, name := range labels {
				if p.Lines[2*j] != name+" · 甲组" || p.Lines[2*j+1] != name+" · 乙组" {
					return x, bad
				}
			}
		} else {
			labels = p.Lines
		}
		if len(ix.Flows) > 0 {
			e := ix.Flows[i]
			if e.Directory+"/" != d || e.Index != i+1 || e.ID != v.ID || !slices.Equal(e.Steps, steps) || !slices.Equal(e.Equipment, labels) {
				return x, bad
			}
		}
		x.warning = x.warning || len(v.Notes) > 0
		x.flows = append(x.flows, view{v.Code, strings.Join(steps, " "), strings.Join(labels, " "), v.Load, v.Process == "多张工单一致的环节顺序"})
	}
	return x, nil
}
