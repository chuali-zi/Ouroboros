package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"
)

func marked(b []byte) bool {
	for _, word := range []string{"DEMO-", "LOCAL-", "演练人员", "虚构分机", "此列不参与生成", `"甲"`, `"乙"`, `"丙"`} {
		if bytes.Contains(b, []byte(word)) {
			return true
		}
	}
	return false
}

// Remove just the top-level annotation, preserving the other bytes rather
// than comparing a re-encoded subset of recognized report fields.
func publicBytes(b []byte, private bool) ([]byte, error) {
	bad := errors.New("unexpected minimization metadata")
	d := json.NewDecoder(bytes.NewReader(b))
	if t, e := d.Token(); e != nil || t != json.Delim('{') {
		return nil, bad
	}
	out := b
	seen := map[string]bool{}
	for start := d.InputOffset(); d.More(); start = d.InputOffset() {
		k, e := d.Token()
		key, ok := k.(string)
		if e != nil || !ok || seen[key] {
			return nil, bad
		}
		seen[key] = true
		var v json.RawMessage
		if d.Decode(&v) != nil {
			return nil, bad
		}
		if key != "minimization" {
			continue
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(v, &fields) != nil || len(fields) != 4 {
			return nil, bad
		}
		for _, name := range []string{"people", "contact", "notes", "local_keys"} {
			if string(fields[name]) != "true" {
				return nil, bad
			}
		}
		end := d.InputOffset()
		if len(seen) == 1 && d.More() {
			end += int64(bytes.IndexByte(b[end:], ',') + 1)
		}
		out = append(slices.Clone(b[:start]), b[end:]...)
	}
	if seen["minimization"] != private || !json.Valid(out) {
		return nil, bad
	}
	return out, nil
}

func verifyBase(r result) error {
	bad := errors.New("invalid baseline archive or batch digest")
	z, err := zip.NewReader(bytes.NewReader(r.zip), int64(len(r.zip)))
	if err != nil || len(z.File) != 5 {
		return bad
	}
	want := map[string]string{"index.json": ""}
	for i, f := range r.After {
		prefix := fmt.Sprintf("flow-%02d/", i+1)
		want[prefix+"scenario.json"] = f.Scene
		want[prefix+"review.json"] = f.Review
	}
	parts := map[string][]byte{}
	var names []string
	for _, entry := range z.File {
		sum, ok := want[entry.Name]
		if !ok || !entry.Mode().IsRegular() || entry.UncompressedSize64 > 32<<10 {
			return bad
		}
		delete(want, entry.Name)
		body, err := entry.Open()
		if err != nil {
			return bad
		}
		data, err := io.ReadAll(io.LimitReader(body, (32<<10)+1))
		closeErr := body.Close()
		if err != nil || closeErr != nil || !json.Valid(data) || marked(data) || len(data) > 32<<10 || sum != "" && sha(data) != sum {
			return bad
		}
		names = append(names, entry.Name)
		parts[entry.Name] = data
	}
	slices.Sort(names)
	var flat bytes.Buffer
	flat.WriteString("ouroboros-renew-v1\x00")
	for _, name := range names {
		flat.WriteString(name)
		flat.WriteByte(0)
		_ = binary.Write(&flat, binary.BigEndian, uint64(len(parts[name])))
		flat.Write(parts[name])
	}
	if len(want) != 0 || sha(flat.Bytes()) != r.Candidate {
		return bad
	}
	return nil
}

type session struct {
	ctx         context.Context
	binary, dir string
	base        result
	calls       int
}

func (s *session) collect() (archive []byte, err error) {
	files, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	old := false
	for _, f := range files {
		if !f.Type().IsRegular() {
			return nil, errors.New("unexpected directory entry")
		}
		name := filepath.Join(s.dir, f.Name())
		b, e := os.ReadFile(name)
		if e != nil {
			return nil, e
		}
		switch f.Name() {
		case "baseline.zip":
			if !bytes.Equal(b, s.base.zip) {
				return nil, errors.New("baseline ZIP was modified")
			}
			old = true
		case "candidate.zip":
			if len(b) == 0 || len(b) > 600<<10 {
				return nil, errors.New("unexpected candidate size")
			}
			if err := os.Remove(name); err != nil {
				return nil, err
			}
			archive = b
		default:
			return nil, errors.New("unexpected output file")
		}
	}
	if old != (s.base.zip != nil) {
		return nil, errors.New("baseline file missing")
	}
	return archive, nil
}

func (s *session) call(t table, m mask, checked bool) (result, error) {
	var r result
	args := []string{"-events", "-input", "-", "-json", "-out", "candidate.zip", "-zip"}
	if s.base.zip != nil {
		args = append(args, "-base", "baseline.zip", "-expect", s.base.Candidate)
	}
	if t.private {
		args = append(args, "-minimize")
	}
	if checked {
		args = append(args, "-sensitivity")
	}
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.binary, args...)
	var out, diag bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &diag
	cmd.Dir, cmd.Env = s.dir, append(os.Environ(), "GOMAXPROCS=1")
	cmd.Stdin = bytes.NewReader(t.omit(m))
	s.calls++
	err := cmd.Run()
	if ctx.Err() != nil {
		return r, ctx.Err()
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return r, err
	}
	if marked(out.Bytes()) || marked(diag.Bytes()) || bytes.Contains(out.Bytes(), []byte(s.dir)) {
		return r, errors.New("source marker in public output")
	}
	r.zip, err = s.collect()
	if err != nil {
		return r, err
	}
	code := cmd.ProcessState.ExitCode()
	if code == 1 {
		return r, errors.New("unexpected rejection of closed orders")
	}
	if code != 0 && code != 3 || diag.Len() > 0 || json.Unmarshal(out.Bytes(), &r.report) != nil || r.Source != "events" || r.Schema != "ouroboros-renew-v1" || len(r.Candidate) != 64 {
		return r, errors.New("invalid decision report or process status")
	}
	if r.Exportable == nil || *r.Exportable != (code == 0) || (r.zip != nil) != (code == 0) || (r.Status == "review") != (code == 3) {
		return r, errors.New("inconsistent exit, decision or ZIP")
	}
	var q map[string]json.RawMessage
	if json.Unmarshal(r.Quality, &q) != nil || len(q) != 2 || string(q["missing_shift"]) != "false" || string(q["missing_load"]) != "false" {
		return r, errors.New("unexpected missing shift or inventory count")
	}
	r.public, err = publicBytes(out.Bytes(), t.private)
	if err != nil {
		return r, err
	}
	if checked {
		r.state, r.risk, err = checkSensitivity(r.Sensitivity)
	} else if r.Sensitivity != nil {
		err = errors.New("sensitivity must default to off")
	}
	return r, err
}
