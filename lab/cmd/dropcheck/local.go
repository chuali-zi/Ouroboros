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
)

type flow struct {
	Index, Variant                                 int
	Industry, Process, Assets, Basis, Load, Shifts string
	Equipment, Stages, Notes                       []string
	Max                                            int    `json:"max_pending"`
	Rate                                           int    `json:"per_check"`
	Scene                                          string `json:"scenario_sha256"`
	Review                                         string `json:"review_sha256"`
}

// All fields below must be identical with and without the optional check.
type facts struct {
	Schema, Source   string
	Before, After    []flow
	Quality, Matches json.RawMessage
	Base             string `json:"baseline_sha256"`
	Candidate        string `json:"candidate_sha256"`
}
type report struct {
	facts
	Status      string
	Reasons     []string
	CanWrite    *bool `json:"exportable"`
	Sensitivity json.RawMessage
}
type result struct {
	report
	code   int
	bundle []byte
}

func sha(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}
func containsInput(data []byte) bool {
	for _, marker := range []string{"DX-", "2026-01-31T", "2026-02-01T", "ouroboros-mapping-v1"} {
		if bytes.Contains(data, []byte(marker)) {
			return true
		}
	}
	return false
}

// Verify the batch digest from the uncompressed members, not from the ZIP
// container or an identifier copied out of the report.
func verifyArchive(r result) error {
	z, e := zip.NewReader(bytes.NewReader(r.bundle), int64(len(r.bundle)))
	n := len(r.After)
	entries := 2 * n
	if n > 1 {
		entries++
	}
	if e != nil || n < 1 || n > 3 || len(z.File) != entries {
		return errors.New("invalid candidate layout")
	}
	members := map[string][]byte{}
	var paths []string
	for _, f := range z.File {
		if !f.Mode().IsRegular() || f.UncompressedSize64 > 64<<10 || members[f.Name] != nil || containsInput([]byte(f.Name)) {
			return errors.New("unexpected archive member")
		}
		h, e := f.Open()
		if e != nil {
			return errors.New("unreadable archive member")
		}
		part, e := io.ReadAll(io.LimitReader(h, (64<<10)+1))
		closeErr := h.Close()
		if e != nil || closeErr != nil || len(part) > 64<<10 || !json.Valid(part) || containsInput(part) {
			return errors.New("invalid or marked archive member")
		}
		members[f.Name] = part
		paths = append(paths, f.Name)
	}
	if n > 1 && members["index.json"] == nil {
		return errors.New("missing synthetic index")
	}
	slices.Sort(paths)
	var b bytes.Buffer
	b.WriteString("ouroboros-renew-v1\x00")
	for _, name := range paths {
		b.WriteString(name)
		b.WriteByte(0)
		binary.Write(&b, binary.BigEndian, uint64(len(members[name])))
		b.Write(members[name])
	}
	if sha(b.Bytes()) != r.Candidate {
		return errors.New("whole batch fingerprint")
	}
	for i, f := range r.After {
		prefix := ""
		if n > 1 {
			prefix = fmt.Sprintf("flow-%02d/", i+1)
		}
		a, b := members[prefix+"scenario.json"], members[prefix+"review.json"]
		if a == nil || b == nil || f.Index != i+1 || sha(a) != f.Scene || sha(b) != f.Review {
			return errors.New("individual pair hashes")
		}
	}
	return nil
}

type session struct {
	dir, bin string
	spec     trial
	src      input
	old      result
}

func prepare(root, bin string, s trial, old result) (session, error) {
	h := session{filepath.Join(root, s.id), bin, s, s.generate(), old}
	if err := os.Mkdir(h.dir, 0700); err != nil {
		return h, err
	}
	if s.base != "" && (old.code != 0 || len(old.bundle) == 0) {
		return h, errors.New("missing successful baseline")
	}
	for name, b := range h.inputs() {
		if err := os.WriteFile(filepath.Join(h.dir, name), b, 0600); err != nil {
			return h, err
		}
	}
	return h, nil
}
func (h session) inputs() map[string][]byte {
	in := map[string][]byte{}
	if h.src.book != nil {
		in["DX-BOOK.json"] = h.src.book
	}
	if h.spec.base != "" {
		in["DX-OLD.zip"] = h.old.bundle
	}
	return in
}

func (h session) inspectOutput(r *result) error {
	entries, e := os.ReadDir(h.dir)
	if e != nil {
		return e
	}
	expected := h.inputs()
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			return errors.New("unexpected result member")
		}
		name := entry.Name()
		path := filepath.Join(h.dir, name)
		data, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		if name == "candidate.zip" {
			if len(data) == 0 {
				return errors.New("empty candidate file")
			}
			r.bundle = data
			if e = os.Remove(path); e != nil {
				return e
			}
		} else {
			if expected[name] == nil || !bytes.Equal(data, expected[name]) {
				return errors.New("unexpected file or changed input")
			}
			delete(expected, name)
		}
	}
	if len(expected) != 0 {
		return errors.New("missing read-only input")
	}
	return nil
}

func (h session) call(ctx context.Context, drop int, checked bool) (result, error) {
	var r result
	c, stop := context.WithTimeout(ctx, 8*time.Second)
	defer stop()
	args := []string{"-json", "-input", "-", "-zip", "-out", "candidate.zip"}
	if h.spec.style.fault != "ordinary" {
		args = append(args, "-events")
	}
	if h.src.book != nil {
		args = append(args, "-mapping", "DX-BOOK.json")
	}
	if h.spec.base != "" {
		args = append(args, "-base", "DX-OLD.zip", "-expect", h.old.Candidate)
	}
	if h.spec.variant != 0 {
		args = append(args, "-variant", strconv.Itoa(h.spec.variant))
	}
	if checked {
		args = append(args, "-sensitivity")
	}
	cmd := exec.CommandContext(c, h.bin, args...)
	cmd.Dir = h.dir
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
	cmd.Stdin = bytes.NewReader(h.src.csvWithout(drop))
	var out, diag bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &diag
	err := cmd.Run()
	if c.Err() != nil {
		return r, c.Err()
	}
	var exited *exec.ExitError
	if err != nil && !errors.As(err, &exited) {
		return r, err
	}
	r.code = cmd.ProcessState.ExitCode()
	if e := h.inspectOutput(&r); e != nil {
		return r, e
	}
	if containsInput(out.Bytes()) || containsInput(diag.Bytes()) || strings.Contains(out.String()+diag.String(), h.dir) {
		return r, errors.New("source identifier exposed")
	}
	if r.code == 1 || r.code == 2 {
		if r.bundle != nil || out.Len() != 0 || diag.Len() == 0 {
			return r, errors.New("invalid error response")
		}
		return r, nil
	}
	if r.code != 0 && r.code != 3 {
		return r, errors.New("unexpected process outcome")
	}
	if diag.Len() != 0 || json.Unmarshal(out.Bytes(), &r.report) != nil || r.Schema != "ouroboros-renew-v1" || r.CanWrite == nil || len(r.Candidate) != 64 || len(r.After) == 0 {
		return r, errors.New("incomplete comparison report")
	}
	source := "events"
	if h.spec.style.fault == "ordinary" {
		source = "adapter"
	}
	if r.Source != source || (len(r.Sensitivity) > 0) != checked {
		return r, errors.New("unexpected check mode")
	}
	if r.Base != h.old.Candidate || !reflect.DeepEqual(r.Before, append([]flow{}, h.old.After...)) {
		return r, errors.New("baseline mismatch")
	}
	if (r.code == 0) != *r.CanWrite || (r.code == 0) != (r.bundle != nil) || (r.code == 3) != (r.Status == "review") {
		return r, errors.New("exit status, report and physical file disagree")
	}
	if r.Reasons == nil || (r.code == 3) != (len(r.Reasons) > 0) {
		return r, errors.New("review reasons missing or unexpected")
	}
	if r.bundle != nil {
		if r.Status != "initial" && r.Status != "same" && r.Status != "variant" {
			return r, errors.New("unexpected export decision")
		}
		if err := verifyArchive(r); err != nil {
			return r, err
		}
	}
	return r, nil
}
