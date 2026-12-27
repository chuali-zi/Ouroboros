package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func sha(s string) string {
	d := sha256.Sum256([]byte(s))
	return hex.EncodeToString(d[:])
}

type tree struct {
	files map[string]string
	dirs  []string
}

func readTree(root string) (tree, error) {
	t := tree{files: map[string]string{}}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root && d.IsDir() {
			return nil
		}
		name, e := filepath.Rel(root, path)
		if e != nil {
			return e
		}
		name = filepath.ToSlash(name)
		if d.IsDir() {
			t.dirs = append(t.dirs, name)
			return nil
		}
		info, e := d.Info()
		if e != nil || !info.Mode().IsRegular() || info.Size() > 64<<10 || len(t.files) >= 20 {
			return errors.New("unexpected synthetic output member")
		}
		raw, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		t.files[name] = string(raw)
		return nil
	})
	return t, err
}

func (t tree) equal(other tree) bool {
	return maps.Equal(t.files, other.files) && slices.Equal(t.dirs, other.dirs)
}

// Framing is part of the batch identifier, including the multi-flow index.
// Build an explicit byte stream from the files, independently of renew.
func (t tree) digest() string {
	names := make([]string, 0, len(t.files))
	for name := range t.files {
		names = append(names, name)
	}
	slices.Sort(names)
	var b bytes.Buffer
	b.WriteString("ouroboros-renew-v1\x00")
	for _, name := range names {
		b.WriteString(name)
		b.WriteByte(0)
		binary.Write(&b, binary.BigEndian, uint64(len(t.files[name])))
		b.WriteString(t.files[name])
	}
	return sha(b.String())
}

type flow struct {
	Index                                          int
	Industry, Basis, Assets, Process, Load, Shifts string
	Equipment, Stages, Notes                       []string
	Variant                                        int
	Pending                                        int    `json:"max_pending"`
	Check                                          int    `json:"per_check"`
	ScenarioHash                                   string `json:"scenario_sha256"`
	ReviewHash                                     string `json:"review_sha256"`
}

func (f flow) description() string {
	return strings.Join(f.Equipment, "+") + "/" + routes[f.Industry+"/"+strings.Join(f.Stages, "/")] + "/" + f.Load + "/" + f.Shifts
}

type batch struct {
	path   string
	tree   tree
	digest string
	flows  []flow
}

func control(dir string, s sample, variant int) (batch, error) {
	t, err := readTree(dir)
	if err != nil {
		return batch{}, err
	}
	a := batch{dir, t, t.digest(), nil}
	n := len(s.want)
	if n == 1 && (len(t.files) != 2 || len(t.dirs) != 0) || n > 1 && (len(t.files) != 2*n+1 || len(t.dirs) != n || t.files["index.json"] == "") {
		return batch{}, errors.New("unexpected control directory layout")
	}
	for _, text := range t.files {
		if containsSource(text) {
			return batch{}, errors.New("control exposed a synthetic marker")
		}
	}
	for i, want := range s.want {
		prefix := ""
		if n > 1 {
			prefix = fmt.Sprintf("flow-%02d/", i+1)
		}
		scene, review := t.files[prefix+"scenario.json"], t.files[prefix+"review.json"]
		var p struct {
			Lines     []string
			Stages    []struct{ Title string }
			Inventory struct {
				Limit int `json:"max_pending"`
				Rate  int `json:"per_check"`
			}
		}
		var r struct {
			Industry, Basis, Assets, Process, Load, Shifts string
			Variant                                        int
			Notes                                          []string `json:"review_notes"`
		}
		if json.Unmarshal([]byte(scene), &p) != nil || json.Unmarshal([]byte(review), &r) != nil || r.Variant != variant || len(p.Lines) == 0 || len(p.Lines)%2 != 0 {
			return batch{}, errors.New("invalid synthetic reference pair")
		}
		f := flow{Index: i + 1, Industry: r.Industry, Basis: r.Basis, Assets: r.Assets, Process: r.Process, Load: r.Load, Shifts: r.Shifts, Variant: r.Variant,
			Pending: p.Inventory.Limit, Check: p.Inventory.Rate, ScenarioHash: sha(scene), ReviewHash: sha(review), Notes: append([]string{}, r.Notes...)}
		for j := 0; j < len(p.Lines); j += 2 {
			left, ok := strings.CutSuffix(p.Lines[j], " · 甲组")
			if !ok || p.Lines[j+1] != left+" · 乙组" {
				return batch{}, errors.New("unexpected equipment pairing")
			}
			f.Equipment = append(f.Equipment, left)
		}
		for _, step := range p.Stages {
			f.Stages = append(f.Stages, step.Title)
		}
		if got := f.description(); got != want {
			return batch{}, fmt.Errorf("adapt control expected %s, got %s", want, got)
		}
		a.flows = append(a.flows, f)
	}
	return a, nil
}

func containsSource(text string) bool {
	for _, marker := range []string{"CANARY-", "CONTROL-", "SYNTHETIC-", "EXAMPLE-", "DEMO-", "演练员工", "演练站点", "2025-12-31T", "2026-01-01T"} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}
