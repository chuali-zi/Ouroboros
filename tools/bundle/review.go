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
	for _, item := range [][2]string{{"adapt", "adapt.html"}, {"renew", "renew.html"}, {"cycles", "cycles.html"}, {"plan/page", "plan.html"}} {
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
	extras, err := renewalExamples(disk)
	if err != nil {
		return nil, err
	}
	files = append(files, extras...)
	files = append(files, artifact.Regular("report/assessment.html", assessment))
	captures, err := observedExample(disk)
	if err != nil {
		return nil, err
	}
	files = append(files, captures...)
	for _, path := range []string{
		"docs/renew.md", "docs/renew-desk.md", "docs/intake.md", "docs/mapping.md", "docs/sensitivity.md", "docs/minimize.md",
		"lab/results/minimize-cost.md", "lab/results/minimize-cost.txt",
		"lab/docs/mincheck.md", "lab/results/mincheck.csv", "lab/results/mincheck.md",
		"lab/docs/paircheck.md", "lab/results/paircheck.csv", "lab/results/paircheck.md",
		"lab/docs/dropcheck.md", "lab/results/dropcheck.md", "lab/results/dropcheck.csv",
		"lab/results/sensitivity-cost.md", "lab/results/sensitivity-cost.txt",
		"lab/docs/subsets.md", "lab/results/subsets.md", "lab/results/subsets.csv",
		"lab/docs/mapcheck.md", "lab/results/mapcheck.md", "lab/results/mapcheck.csv", "lab/results/mapping-cost.md", "lab/results/mapping-cost.txt",
		"lab/docs/renewcheck.md", "lab/results/renewcheck.md", "lab/results/renewcheck.csv", "lab/results/renew-cost.md", "lab/results/renew-cost.txt",
		"lab/docs/handover-findings.md", "lab/docs/handoverboard.md",
		"docs/observe.md", "docs/adaptive-quickstart.md", "lab/docs/observecheck.md", "lab/results/observecheck.md", "lab/results/sdk-observe.json",
		"docs/field-assessment.md", "docs/rotation.md",
		"lab/docs/fitmatrix.md", "lab/docs/numbering.md", "lab/docs/fitguards.md",
		"lab/results/fitguards.md", "lab/results/fitguards.csv", "lab/docs/rotcheck.md",
		"lab/results/rotcheck.md", "lab/results/rotcheck.csv", "lab/results/rotation-cost.md",
		"lab/results/rotation-cost.txt", "lab/docs/toolcheck.md", "lab/results/toolcheck.md",
		"lab/results/sdk-sample.json", "lab/results/sdk-tools.json", "lab/docs/contextfit-findings.md",
		"lab/results/adapted.csv", "lab/results/adapted.md",
		"lab/results/numbering.md", "lab/results/numbering.csv", "lab/results/fitmatrix.md", "lab/results/fitmatrix.csv", "lab/results/adapt-cost.md", "lab/results/adapt-cost.txt",
		"docs/brief.html", "research/index.html", "lab/scenarios/archive-one.json", "lab/scenarios/archive-three.json", "lab/results/depth.md", "lab/results/depth.csv",
		"lab/scenarios/archive-deep.json", "lab/docs/rounds.md", "lab/results/rounds-v6.md", "lab/results/rounds-v6.jsonl"} {
		b, err := fs.ReadFile(disk, path)
		if err != nil {
			return nil, err
		}
		files = append(files, artifact.Regular(path, b))
	}
	compare, err := labView(tmp, "compare", "compare")
	if err != nil {
		return nil, err
	}
	for _, f := range records[1:] {
		if !bytes.Contains(compare.Data, []byte(checksum(f.Data))) {
			return nil, fmt.Errorf("viewer and original differ: %s", f.Name)
		}
	}
	files = append(files, compare)
	files = append(files, records...)
	for _, view := range []struct{ cmd, name, study string }{
		{"contextboard", "context", "contextfit"},
		{"handoverboard", "handover", "handover"},
	} {
		web, err := labView(tmp, view.cmd, view.name)
		if err != nil {
			return nil, err
		}
		data, err := studyFiles(disk, view.study, web.Data)
		if err != nil {
			return nil, err
		}
		files = append(files, web)
		files = append(files, data...)
	}
	return files, nil
}

// These independent viewers pin every source digest in their own code.
// Verify the exact bytes also made it into the archive. Unknown files,
// alternative names and private recordings must never be discovered via glob.
func studyFiles(disk fs.FS, study string, page []byte) ([]artifact.File, error) {
	if study != "contextfit" && study != "handover" {
		return nil, errors.New("unknown review study")
	}
	paths := []string{"lab/docs/" + study + "-protocol.md", "lab/results/" + study + ".md"}
	for _, m := range []string{"Qwen3-0.6B-Q8_0", "Qwen3-1.7B-Q8_0", "qwen2.5-1.5b-instruct-q4_k_m"} {
		paths = append(paths, "lab/results/"+study+"/"+study+"-"+m+".jsonl")
	}
	var files []artifact.File
	for _, name := range paths {
		raw, err := fs.ReadFile(disk, name)
		if err != nil {
			return nil, err
		}
		if len(raw) == 0 || !bytes.Contains(page, []byte(checksum(raw))) {
			return nil, fmt.Errorf("viewer and original differ: %s", name)
		}
		files = append(files, artifact.Regular(name, raw))
	}
	return files, nil
}

// Build in the independent lab module. The product never imports it.
func labView(tmp, tool, name string) (artifact.File, error) {
	sdk := "go"
	if runtime.GOOS == "windows" {
		sdk += ".exe"
	}
	dest, err := filepath.Abs(filepath.Join(tmp, name+".html"))
	if err != nil {
		return artifact.File{}, err
	}
	cmd := exec.Command(filepath.Join(runtime.GOROOT(), "bin", sdk), "run", "-buildvcs=false", "./cmd/"+tool, "-out", dest)
	cmd.Dir = "lab"
	cmd.Env = append(os.Environ(), "GOOS="+runtime.GOOS, "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "GOWORK=off", "GOFLAGS=")
	cmd.Stderr = os.Stderr
	if err = cmd.Run(); err != nil {
		return artifact.File{}, err
	}
	body, err := os.ReadFile(dest)
	if err != nil {
		return artifact.File{}, err
	}
	return artifact.Regular("lab/"+name+".html", body), nil
}
