package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

func digest(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

type flow struct {
	Index, Variant         int
	Industry, Load, Shifts string
	Equipment, Stages      []string
	Scene                  string `json:"scenario_sha256"`
	Review                 string `json:"review_sha256"`
}

func (f flow) label() string {
	actual := strings.Join([]string{f.Industry, strings.Join(f.Equipment, "+"), strings.Join(f.Stages, "-"), f.Load, f.Shifts}, "/")
	for label, description := range expected {
		if description == actual {
			return label
		}
	}
	return "?"
}

type report struct {
	Schema, Status, Source string
	Exportable             *bool
	Before, After          []flow
	Matches                []struct {
		From, To int
		Verdict  string
	}
	Quality *struct {
		Load  *bool `json:"missing_load"`
		Shift *bool `json:"missing_shift"`
	}
	Base  string `json:"baseline_sha256"`
	Batch string `json:"candidate_sha256"`
}

func (p report) quality() string {
	switch q := p.Quality; {
	case q == nil:
		return "-"
	case q.Load == nil || q.Shift == nil:
		return "?"
	case *q.Load && *q.Shift:
		return "both"
	case *q.Load:
		return "load"
	case *q.Shift:
		return "shift"
	default:
		return "ok"
	}
}

func marked(text string) bool {
	for _, marker := range []string{"井下泵站", "医疗设备类型", "MC-", "DEMO-", "业别码", "单据流水", "清点件数", "动作码", "排班码", "业务顺位", "编码域", "K1", "H7", "A10", "B32", "Z90", "2026-01-01T", "2025-12-31T", "NaN", "nAn", "ouroboros-mapping-v1"} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

// Read without extracting files. Both the ZIP container and the framed
// member digest are relevant; neither substitutes for inspecting its pairs.
func inspect(raw string, p report) error {
	z, e := zip.NewReader(strings.NewReader(raw), int64(len(raw)))
	n := len(p.After)
	if e != nil || n < 1 || n > 2 || len(z.File) != 2*n+n-1 {
		return errors.New("ZIP layout")
	}
	members := map[string]string{}
	var names []string
	for _, f := range z.File {
		if f.UncompressedSize64 > 64<<10 || !f.Mode().IsRegular() {
			return errors.New("ZIP member shape")
		}
		r, e := f.Open()
		if e != nil {
			return errors.New("ZIP member unavailable")
		}
		data, e := io.ReadAll(io.LimitReader(r, (64<<10)+1))
		err := r.Close()
		if e != nil || err != nil || len(data) > 64<<10 || !json.Valid(data) || marked(string(data)) {
			return errors.New("ZIP member invalid or marked")
		}
		if _, exists := members[f.Name]; exists {
			return errors.New("duplicate ZIP member")
		}
		members[f.Name] = string(data)
		names = append(names, f.Name)
	}
	if n > 1 && members["index.json"] == "" {
		return errors.New("missing group index")
	}
	var stream bytes.Buffer
	stream.WriteString("ouroboros-renew-v1\x00")
	slices.Sort(names)
	for _, name := range names {
		stream.WriteString(name)
		stream.WriteByte(0)
		binary.Write(&stream, binary.BigEndian, uint64(len(members[name])))
		stream.WriteString(members[name])
	}
	if digest(stream.String()) != p.Batch {
		return errors.New("whole batch digest")
	}
	for i, f := range p.After {
		dir := ""
		if n > 1 {
			dir = fmt.Sprintf("flow-%02d/", i+1)
		}
		scene, review := members[dir+"scenario.json"], members[dir+"review.json"]
		if scene == "" || review == "" || digest(scene) != f.Scene || digest(review) != f.Review {
			return errors.New("pair digests")
		}
		var s struct {
			Lines  []string
			Stages []struct{ Title string }
		}
		var r struct {
			Industry, Load, Shifts string
			Variant                int
		}
		if json.Unmarshal([]byte(scene), &s) != nil || json.Unmarshal([]byte(review), &r) != nil || len(f.Equipment) != 1 {
			return errors.New("pair structure")
		}
		actual := flow{Industry: r.Industry, Load: r.Load, Shifts: r.Shifts, Equipment: f.Equipment}
		for _, stage := range s.Stages {
			actual.Stages = append(actual.Stages, stage.Title)
		}
		if actual.label() != f.label() || f.Variant != r.Variant || !slices.Equal(s.Lines, []string{f.Equipment[0] + " · 甲组", f.Equipment[0] + " · 乙组"}) {
			return errors.New("pair disagrees with labels")
		}
	}
	return nil
}

type observation struct {
	code                                        int
	output, zip, status, quality, labels, links string
	p                                           report
	problems                                    []string
}

func (o *observation) require(condition bool, what string) {
	if !condition {
		o.problems = append(o.problems, what)
	}
}

func (o *observation) analyze(t trial, diagnostic string, old observation) {
	o.require(o.code == t.exit(), "exit")
	o.require(!marked(o.output+diagnostic), "source marker")
	o.require((o.zip != "") == t.write(), "export")
	if o.code == 1 || o.code == 2 {
		o.status = "invalid"
		if o.code == 2 {
			o.status = "usage"
		}
		o.require(o.output == "" && diagnostic != "" && len(diagnostic) < 1024 && utf8.ValidString(diagnostic), "diagnostic")
		return
	}
	o.require(diagnostic == "", "stderr")
	if json.Unmarshal([]byte(o.output), &o.p) != nil {
		o.require(false, "expected JSON")
		return
	}
	p := o.p
	o.status, o.quality = p.Status, p.quality()
	source := "events"
	if t.mode == "ordinary" {
		source = "adapter"
	}
	o.require(p.Schema == "ouroboros-renew-v1" && p.Source == source, "report header")
	o.require(o.status == t.status && p.Exportable != nil && *p.Exportable == t.write(), "decision")
	o.require(o.quality == t.quality, "quality flags")
	o.require(p.Base == old.p.Batch && reflect.DeepEqual(p.Before, append([]flow{}, old.p.After...)), "old batch")
	o.require(len(p.Batch) == 64, "candidate digest")
	if t.base != "" {
		same := t.status == "same" || t.links == "1>1:same"
		o.require((p.Base == p.Batch) == same, "cross-batch equivalence")
	}
	var labels, links []string
	for i, f := range p.After {
		o.require(f.Index == i+1 && f.Variant == max(1, t.variant) && len(f.Scene) == 64 && len(f.Review) == 64, "flow fields")
		labels = append(labels, f.label())
	}
	for _, m := range p.Matches {
		links = append(links, fmt.Sprintf("%d>%d:%s", m.From, m.To, m.Verdict))
	}
	o.labels, o.links = strings.Join(labels, " "), strings.Join(links, " ")
	o.require(o.labels == t.labels, "business labels")
	o.require(o.links == t.links, "cross-batch matching")
	if o.zip != "" {
		if err := inspect(o.zip, p); err != nil {
			o.require(false, err.Error())
		}
	}
}

// The only process is the trusted local renew executable. No user dataset,
// arguments, network service or persistent credentials are accepted.
func invoke(ctx context.Context, root, bin string, t trial, old observation, control bool) (observation, error) {
	var o observation
	dir, err := os.MkdirTemp(root, t.id+"-")
	if err != nil {
		return o, err
	}
	args := []string{"-json", "-input", "-", "-zip", "-out", "candidate.zip"}
	if t.mode != "ordinary" && t.mode != "misuse" {
		args = append(args, "-events")
	}
	if t.variant != 0 {
		args = append(args, "-variant", strconv.Itoa(t.variant))
	}
	input := t.input
	files := map[string]string{}
	if control {
		input = t.plain
	} else if t.config != "" {
		files["MC-BOOK.json"] = t.config
		args = append(args, "-mapping", "MC-BOOK.json")
	}
	if t.base != "" {
		if old.zip == "" {
			return o, errors.New("missing verified ZIP baseline")
		}
		files["MC-BASE.zip"] = old.zip
		args = append(args, "-base", "MC-BASE.zip", "-expect", old.p.Batch)
	}
	for name, text := range files {
		if err = os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
			return o, err
		}
	}
	c, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	cmd := exec.CommandContext(c, bin, args...)
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	e := cmd.Run()
	if c.Err() != nil {
		return o, c.Err()
	}
	var nonzero *exec.ExitError
	if e != nil && !errors.As(e, &nonzero) {
		return o, e
	}
	o.code, o.output = cmd.ProcessState.ExitCode(), stdout.String()
	entries, e := os.ReadDir(dir)
	if e != nil {
		return o, e
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() {
			o.require(false, "unexpected file type")
			continue
		}
		raw, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			return o, e
		}
		if name == "candidate.zip" {
			o.require(t.write() && len(raw) > 0, "unexpected candidate")
			o.zip = string(raw)
		} else {
			before, known := files[name]
			o.require(known && before == string(raw), "read-only file changed")
			delete(files, name)
		}
	}
	o.require(len(files) == 0, "read-only file missing")
	o.analyze(t, stderr.String(), old)
	return o, nil
}

type result struct {
	trial
	got               observation
	jsonSame, zipSame string
}

func evaluate(bin string) ([]result, error) {
	first, timed, err := public(filepath.Join("..", "examples", "intake"))
	if err != nil {
		return nil, err
	}
	root, err := os.MkdirTemp("", "ouroboros-mapcheck-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(root)
	ctx, stop := context.WithTimeout(context.Background(), 90*time.Second)
	defer stop()
	previous := map[string]observation{}
	var rows []result
	for _, t := range design(first, timed) {
		if err := t.check(); err != nil {
			return nil, err
		}
		old := previous[t.base]
		row := result{trial: t, jsonSame: "-", zipSame: "-"}
		var reference observation
		if t.paired() {
			reference, err = invoke(ctx, root, bin, t, old, true)
			if err != nil {
				return nil, err
			}
			if len(reference.problems) > 0 {
				return nil, fmt.Errorf("%s standard control: %v", t.id, reference.problems)
			}
			previous[t.id] = reference
		}
		row.got, err = invoke(ctx, root, bin, t, old, false)
		if err != nil {
			return nil, err
		}
		if t.paired() {
			row.jsonSame = strconv.FormatBool(row.got.output == reference.output)
			row.got.require(row.jsonSame == "true", "JSON differs")
			if t.write() {
				row.zipSame = strconv.FormatBool(row.got.zip == reference.zip)
				row.got.require(row.zipSame == "true", "ZIP differs")
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}
