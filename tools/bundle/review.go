package main

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/chuali-zi/Ouroboros/tools/internal/artifact"
)

//go:embed start.html
var entry []byte

// Keep the review kit separate from the four-page product release. Only
// the fixed recordings selected by the lab tool are allowed in the kit.
var recorded = regexp.MustCompile(`^([0-9a-f]{64})  (results/(workflow|feedback|routing|chain)/([a-z]+)-(Qwen3-0\.6B-Q8_0|Qwen3-1\.7B-Q8_0|qwen2\.5-1\.5b-instruct-q4_k_m)\.jsonl)$`)

func evidence(files fs.FS) ([]artifact.File, error) {
	const list = "lab/fixtures/compare.sha256"
	manifest, err := fs.ReadFile(files, list)
	if err != nil {
		return nil, err
	}
	result := []artifact.File{artifact.Regular(list, manifest)}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(manifest), "\n"), "\n") {
		m := recorded.FindStringSubmatch(line)
		if len(m) == 0 || m[3] != m[4] || seen[m[2]] {
			return nil, errors.New("unexpected study or duplicate path")
		}
		name := "lab/" + m[2]
		b, err := fs.ReadFile(files, name)
		if err != nil {
			return nil, err
		}
		if checksum(b) != m[1] {
			return nil, fmt.Errorf("recording changed: %s", name)
		}
		seen[m[2]] = true
		result = append(result, artifact.Regular(name, b))
	}
	if len(seen) != 12 {
		return nil, errors.New("expected four complete studies")
	}
	return result, nil
}

func reviewKit(tmp string, product []artifact.File) ([]artifact.File, error) {
	disk := os.DirFS(".")
	records, err := evidence(disk)
	if err != nil {
		return nil, err
	}
	files := []artifact.File{artifact.Regular("Start.html", entry)}
	for _, f := range product {
		f.Name = "product/" + f.Name
		files = append(files, f)
	}
	// Review companions do not change the smaller four-page offline
	// distribution or introduce any dependency on the research modules.
	for _, item := range [][2]string{{"adapt", "adapt.html"}, {"cycles", "cycles.html"}, {"plan/page", "plan.html"}} {
		page, err := buildPage(tmp, item[0], item[1])
		if err != nil {
			return nil, err
		}
		page.Name = "product/" + page.Name
		files = append(files, page)
	}
	items, err := sharedExamples("examples/adapt/")
	if err != nil {
		return nil, err
	}
	files = append(files, items...)
	files = append(files, artifact.Regular("report/assessment.html", assessment))
	for _, path := range []string{
		"docs/field-assessment.md", "lab/results/adapted.csv", "lab/results/adapted.md",
		"lab/results/numbering.md", "lab/results/numbering.csv", "lab/results/fitmatrix.md", "lab/results/fitmatrix.csv", "lab/results/adapt-cost.md", "lab/results/adapt-cost.txt",
		"docs/brief.html", "research/index.html", "lab/scenarios/archive-one.json", "lab/scenarios/archive-three.json", "lab/results/depth.md", "lab/results/depth.csv",
		"lab/scenarios/archive-deep.json", "lab/docs/rounds.md", "lab/results/rounds-v6.md", "lab/results/rounds-v6.jsonl"} {
		b, err := fs.ReadFile(disk, path)
		if err != nil {
			return nil, err
		}
		files = append(files, artifact.Regular(path, b))
	}
	// The viewer is built inside the independent lab module. In particular,
	// the product never imports an experiment package.
	sdk := "go"
	if runtime.GOOS == "windows" {
		sdk += ".exe"
	}
	dest, err := filepath.Abs(filepath.Join(tmp, "compare.html"))
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(filepath.Join(runtime.GOROOT(), "bin", sdk), "run", "-buildvcs=false", "./cmd/compare", "-out", dest)
	cmd.Dir = "lab"
	cmd.Env = append(os.Environ(), "GOOS="+runtime.GOOS, "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "GOWORK=off", "GOFLAGS=")
	cmd.Stderr = os.Stderr
	if err = cmd.Run(); err != nil {
		return nil, err
	}
	compare, err := os.ReadFile(dest)
	if err != nil {
		return nil, err
	}
	for _, f := range records[1:] {
		if !bytes.Contains(compare, []byte(checksum(f.Data))) {
			return nil, fmt.Errorf("viewer and original differ: %s", f.Name)
		}
	}
	files = append(files, artifact.Regular("lab/compare.html", compare))
	return append(files, records...), nil
}
