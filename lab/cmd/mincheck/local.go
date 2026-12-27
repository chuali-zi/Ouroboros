package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"time"
)

// cacheKey identifies an exact clean control. Reuse it for single-column
// probes which share all their business fields and CLI options.
type cacheKey struct {
	form             source
	data, book, base string
}

type run struct {
	ctx                         context.Context
	dir, binary, previous       string
	calls, controls, historical int
	cache                       map[cacheKey]result
}

func (r *run) control(s source, in document, old result) (result, error) {
	k := cacheKey{s, digest(in.csv), digest(in.mapping), old.Candidate}
	if saved, ok := r.cache[k]; ok {
		return saved, nil
	}
	current, err := r.call(r.binary, s, in, old, false)
	if err != nil {
		return result{}, err
	}
	if !current.corresponds(s) {
		return result{}, errors.New("clean control does not match assigned business labels")
	}
	r.controls++
	if r.previous != "" {
		previous, err := r.call(r.previous, s, in, old, false)
		if err != nil {
			return result{}, err
		}
		if !bytes.Equal(current.public, previous.public) || !bytes.Equal(current.zip, previous.zip) {
			return result{}, errors.New("previous and current clean outputs differ")
		}
		r.historical++
	}
	r.cache[k] = current
	return current, nil
}

func output(dir string, inputs map[string][]byte) ([]byte, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var archive []byte
	for _, f := range files {
		if !f.Type().IsRegular() {
			return nil, errors.New("unexpected output entry")
		}
		data, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			return nil, err
		}
		if f.Name() == "candidate.zip" {
			if len(data) == 0 || len(data) > 600<<10 {
				return nil, errors.New("unexpected archive size")
			}
			archive = data
		} else {
			if original, ok := inputs[f.Name()]; !ok || !bytes.Equal(data, original) {
				return nil, errors.New("unexpected file or modified input")
			}
			delete(inputs, f.Name())
		}
	}
	if len(inputs) != 0 {
		return nil, errors.New("input file missing")
	}
	return archive, nil
}

func (r *run) call(bin string, s source, in document, old result, minimize bool) (result, error) {
	var answer result
	r.calls++
	dir := filepath.Join(r.dir, strconv.Itoa(r.calls))
	if err := os.Mkdir(dir, 0700); err != nil {
		return answer, err
	}
	defer os.RemoveAll(dir)
	args := []string{"-json", "-input", "-", "-zip", "-out", "candidate.zip"}
	files := map[string][]byte{}
	if !s.ordinary {
		args = append(args, "-events")
	}
	if in.mapping != nil {
		args = append(args, "-mapping", "MX-BOOK.json")
		files["MX-BOOK.json"] = in.mapping
	}
	if s.base != "" {
		if old.zip == nil {
			return answer, errors.New("missing clean reference ZIP")
		}
		args = append(args, "-base", "MX-BASE.zip", "-expect", old.Candidate)
		files["MX-BASE.zip"] = old.zip
	}
	if s.variant != 0 {
		args = append(args, "-variant", strconv.Itoa(s.variant))
	}
	if s.check != "" {
		args = append(args, "-sensitivity")
	}
	if minimize {
		args = append(args, "-minimize")
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			return answer, err
		}
	}
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
	defer cancel()
	var out, diag bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), "GOMAXPROCS=1")
	cmd.Stdin = bytes.NewReader(in.csv)
	cmd.Stdout, cmd.Stderr = &out, &diag
	err := cmd.Run()
	if ctx.Err() != nil {
		return answer, ctx.Err()
	}
	var rejected *exec.ExitError
	if err != nil && !errors.As(err, &rejected) {
		return answer, err
	}
	answer.zip, err = output(dir, files)
	if err != nil {
		return answer, err
	}
	if marked(out.Bytes()) || marked(diag.Bytes()) || bytes.Contains(out.Bytes(), []byte(dir)) || bytes.Contains(diag.Bytes(), []byte(dir)) {
		return answer, errors.New("input marker exposed in report or diagnostic")
	}
	code := cmd.ProcessState.ExitCode()
	if code == 1 || code == 2 {
		if out.Len() != 0 || diag.Len() == 0 || answer.zip != nil {
			return answer, errors.New("unexpected output on rejection")
		}
		answer.Status = []string{"", "invalid", "usage"}[code]
		return answer, nil
	}
	if code != 0 && code != 3 {
		return answer, fmt.Errorf("unexpected exit code %d", code)
	}
	if diag.Len() != 0 || json.Unmarshal(out.Bytes(), &answer.report) != nil || answer.Schema != "ouroboros-renew-v1" || len(answer.Candidate) != 64 {
		return answer, errors.New("missing or invalid decision")
	}
	if answer.Exportable == nil || *answer.Exportable != (code == 0) || (code == 0) != (answer.zip != nil) || (code == 3) != (answer.Status == "review") {
		return answer, errors.New("exit code, exportable, review and ZIP disagree")
	}
	expectedSource := "events"
	if s.ordinary {
		expectedSource = "adapter"
	}
	if answer.Source != expectedSource || answer.Baseline != old.Candidate || len(answer.Before) != len(old.After) || len(old.After) != 0 && !reflect.DeepEqual(answer.Before, old.After) {
		return answer, errors.New("source or baseline mismatch")
	}
	var info json.RawMessage
	answer.public, info, err = splitReport(out.Bytes())
	if err != nil {
		return answer, err
	}
	if minimize {
		answer.removed, err = parseInfo(info)
		if err != nil {
			return answer, err
		}
	} else if info != nil {
		return answer, errors.New("minimization appeared on the ordinary path")
	}
	if answer.zip != nil {
		if err := answer.inspectZIP(); err != nil {
			return answer, err
		}
	}
	return answer, nil
}
