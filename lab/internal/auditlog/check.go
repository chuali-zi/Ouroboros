// Package auditlog checks only the controlled, finite handover experiment.
// It never accepts a tool request, a free-text prompt or a remote endpoint.
package auditlog

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/localmcp"
)

type Info struct {
	Digest   string `json:"trace_sha256"`
	Bytes    int    `json:"trace_bytes"`
	Early    int    `json:"early"`
	Followed int    `json:"followed"`
}

const limit = 64

func sum(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func read(path string, max int) ([]byte, error) {
	stat, e := os.Lstat(path)
	if e != nil || !stat.Mode().IsRegular() || stat.Size() <= 0 || stat.Size() > int64(max) {
		return nil, errors.New("auditlog: invalid regular file")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !os.SameFile(stat, info) {
		return nil, errors.New("auditlog: file changed")
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if e != nil || len(b) != int(stat.Size()) {
		return nil, errors.New("auditlog: incomplete file")
	}
	return b, nil
}

func files(dir string) (string, []byte, []byte, error) {
	bad := errors.New("auditlog: expected one completed session")
	info, e := os.Lstat(dir)
	if e != nil || !info.IsDir() {
		return "", nil, nil, bad
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 1 || !entries[0].IsDir() || !strings.HasPrefix(entries[0].Name(), "session-") || entries[0].Name() == "session-" {
		return "", nil, nil, bad
	}
	folder := filepath.Join(dir, entries[0].Name())
	content, e := os.ReadDir(folder)
	if e != nil || len(content) != 2 || content[0].Name() != "events.jsonl" || content[1].Name() != "report.html" {
		return "", nil, nil, bad
	}
	name := filepath.Join(folder, "events.jsonl")
	trace, e := read(name, 32<<10)
	if e != nil {
		return "", nil, nil, e
	}
	page, e := read(filepath.Join(folder, "report.html"), 1<<20)
	return name, trace, page, e
}

type output struct{ b bytes.Buffer }

func (w *output) Write(p []byte) (int, error) {
	if w.b.Len()+len(p) > 1<<20 {
		return 0, errors.New("auditlog: oversized replay")
	}
	return w.b.Write(p)
}

func replay(ctx context.Context, binary, scenario, review, name string, html bool) ([]byte, error) {
	child, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	args := []string{"-replay", name, "-scenario", scenario, "-review", review}
	if html {
		args = append(args, "-html")
	}
	cmd := exec.CommandContext(child, binary, args...)
	var out output
	cmd.Stdout = &out
	if e := cmd.Run(); e != nil {
		return nil, fmt.Errorf("auditlog: replay failed: %w", e)
	}
	return out.b.Bytes(), nil
}

// Check expects a successfully closed OpenObserved session. Calls include
// the initial plan and all controlled setup decisions. A stopped ledger
// cannot receive further actions here, since a rejected new decision and
// a repeated Stop can have indistinguishable structured results. For the
// same reason the short experiment must finish before the 64th decision.
// The digest covers the entire JSONL file including its closing checksum.
func Check(ctx context.Context, binary, scenario, review, dir string, calls []localmcp.Result) (Info, error) {
	if ctx == nil {
		return Info{}, errors.New("auditlog: nil context")
	}
	for _, path := range []*string{&binary, &scenario, &review, &dir} {
		if *path == "" {
			return Info{}, errors.New("auditlog: missing local path")
		}
		abs, e := filepath.Abs(*path)
		if e != nil {
			return Info{}, e
		}
		*path = abs
	}
	if err := ctx.Err(); err != nil {
		return Info{}, err
	}
	name, trace, html, e := files(dir)
	if e != nil {
		return Info{}, e
	}
	source, e := read(scenario, 1<<20)
	if e != nil {
		return Info{}, e
	}
	approval, e := read(review, 1<<20)
	if e != nil {
		return Info{}, e
	}
	expected, events, e := project(source, approval, calls)
	if e != nil {
		return Info{}, e
	}
	if !bytes.Equal(trace, events) {
		return Info{}, errors.New("auditlog: saved events differ from the calls")
	}
	raw, e := replay(ctx, binary, scenario, review, name, false)
	if e != nil {
		return Info{}, e
	}
	encoded, e := json.Marshal(expected)
	if e != nil || !bytes.Equal(raw, append(encoded, '\n')) {
		return Info{}, errors.New("auditlog: replay rows, chains or totals differ from the calls")
	}
	rendered, e := replay(ctx, binary, scenario, review, name, true)
	if e != nil {
		return Info{}, e
	}
	if !bytes.Equal(rendered, html) {
		return Info{}, errors.New("auditlog: HTML differs from replay")
	}
	current, tr, page, e := files(dir)
	if e != nil || name != current || !bytes.Equal(trace, tr) || !bytes.Equal(html, page) {
		return Info{}, errors.New("auditlog: session changed during replay")
	}
	return Info{Digest: sum(trace), Bytes: len(trace), Early: expected.Summary.Early, Followed: expected.Summary.Followed}, nil
}
