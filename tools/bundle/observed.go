package main

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/watch"
	"github.com/chuali-zi/Ouroboros/internal/watchreport"
	"github.com/chuali-zi/Ouroboros/tools/internal/artifact"
	"github.com/chuali-zi/Ouroboros/tools/internal/samples"
)

const requestDigest = "f57efbc9f92fb26a0a222b27b12311f266a0005b7a68a20368e4d176e4a63d04"

// The example in the offline and native kits is generated afresh only
// from the two public fixtures. Never discover or package actual sessions.
func observedExample(disk fs.FS) ([]artifact.File, error) {
	const name = "examples/observe/handover.jsonl"
	requests, e := fs.ReadFile(disk, name)
	if e != nil || checksum(requests) != requestDigest {
		return nil, errors.New("expected the public synthetic handover input")
	}
	dir, e := fs.Sub(disk, "examples/adapt")
	if e != nil {
		return nil, e
	}
	inputs, e := samples.Load(dir)
	if e != nil {
		return nil, e
	}
	var src []byte
	for _, item := range inputs {
		if item.Name == "mine-branches.csv" {
			src = item.Data
		}
	}
	templates, e := adapt.AnalyzeAll(src, "auto")
	if e != nil {
		return nil, e
	}
	batch, e := adapt.Assemble(templates, 1)
	if e != nil {
		return nil, e
	}
	var trace bytes.Buffer
	rep, e := watch.Capture(batch.Profiles[0], batch.Reviews[0], 64, bytes.NewReader(requests), io.Discard, &trace)
	if e != nil {
		return nil, e
	}
	if rep.Summary.Decisions != 8 || rep.Summary.Reads != 2 || rep.Summary.Replays != 1 || len(rep.Chains) != 1 ||
		rep.Chains[0] != (watch.Chain{Slot: 1, Job: 1, NextJob: 3, Archive: 9, Read: 11, Resume: 14, Carried: true}) {
		return nil, errors.New("unexpected handover outcome")
	}
	page, e := watchreport.Render(rep)
	if e != nil {
		return nil, e
	}
	return []artifact.File{
		artifact.Regular(name, requests),
		artifact.Regular("examples/observe/events.jsonl", trace.Bytes()),
		artifact.Regular("examples/observe/report.html", page),
	}, nil
}

// Run the actual host executable next to the base smoke test. A capture
// must reproduce both the example bytes and the protocol on normal stdout.
func addObservation(tmp, host string, common []artifact.File) ([]artifact.File, error) {
	demo, e := observedExample(os.DirFS("."))
	if e != nil {
		return nil, e
	}
	cmdPath := func(name string) string { return filepath.Join(tmp, host+"-"+releaseFile(host, name)) }
	if v, e := exec.Command(cmdPath("observe"), "-version").Output(); e != nil || strings.TrimSpace(string(v)) != "Ouroboros Observe v0.1.0" {
		return nil, errors.New("unexpected observer version")
	}
	base := filepath.Join(tmp, "preview", "flow-01")
	args := []string{"-mcp", "-scenario", filepath.Join(base, "scenario.json"), "-review", filepath.Join(base, "review.json")}
	unobserved := exec.Command(cmdPath("rotation"), args...)
	unobserved.Stdin = bytes.NewReader(demo[0].Data)
	want, e := unobserved.Output()
	if e != nil {
		return nil, e
	}
	captures := filepath.Join(tmp, "captures")
	if e = os.Mkdir(captures, 0700); e != nil {
		return nil, e
	}
	observed := exec.Command(cmdPath("observe"), append(args, "-dir", captures)...)
	observed.Stdin = bytes.NewReader(demo[0].Data)
	got, e := observed.Output()
	if e != nil || !bytes.Equal(want, got) {
		return nil, errors.New("observed stdio differs from local handover")
	}
	dirs, e := os.ReadDir(captures)
	if e != nil || len(dirs) != 1 || !dirs[0].IsDir() {
		return nil, errors.New("expected one audit directory")
	}
	for _, f := range demo[1:] {
		b, e := os.ReadFile(filepath.Join(captures, dirs[0].Name(), filepath.Base(f.Name)))
		if e != nil || !bytes.Equal(f.Data, b) {
			return nil, errors.New("host and offline audit differ")
		}
	}
	guide, e := os.ReadFile("docs/observe.md")
	if e != nil {
		return nil, e
	}
	for i, f := range common {
		if f.Name == "README.md" {
			common[i].Name = "adaptive-quickstart.md"
		}
	}
	common = append(common, artifact.Regular("README.md", guide))
	return append(common, demo...), nil
}
