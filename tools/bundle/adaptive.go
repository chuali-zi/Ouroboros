package main

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/chuali-zi/Ouroboros/tools/internal/artifact"
	"github.com/chuali-zi/Ouroboros/tools/internal/samples"
)

//go:embed assessment.html
var assessment []byte

// The full kit groups tools under product/ and checklists under report/.
// The native archive keeps the same pages side by side instead.
func flatAssessment() ([]byte, error) {
	link := []byte("href=\"../product/adapt.html\"")
	if bytes.Count(assessment, link) != 1 {
		return nil, errors.New("unexpected assessment link")
	}
	return bytes.Replace(assessment, link, []byte("href=\"adapt.html\""), 1), nil
}

func releaseFile(platform, name string) string {
	if strings.HasPrefix(platform, "windows-") {
		return name + ".exe"
	}
	return name
}

func sharedExamples(prefix string) ([]artifact.File, error) {
	items, e := samples.Load(os.DirFS("examples/adapt"))
	if e != nil {
		return nil, e
	}
	var out []artifact.File
	for _, item := range items {
		out = append(out, artifact.Regular(prefix+item.Name, item.Data))
	}
	return out, nil
}

func adaptiveFiles(tmp string) ([]artifact.File, error) {
	page, e := buildPage(tmp, "adapt", "adapt.html")
	if e != nil {
		return nil, e
	}
	check, e := flatAssessment()
	if e != nil {
		return nil, e
	}
	common := []artifact.File{page, artifact.Regular("assessment.html", check)}
	for _, f := range [][2]string{
		{"docs/adaptive-quickstart.md", "README.md"},
		{"docs/field-assessment.md", "field-assessment.md"},
		{"SECURITY.md", "SECURITY.md"},
		{filepath.Join(runtime.GOROOT(), "LICENSE"), "Go-LICENSE.txt"},
	} {
		b, e := os.ReadFile(f[0])
		if e != nil {
			return nil, e
		}
		common = append(common, artifact.Regular(f[1], b))
	}
	items, e := sharedExamples("examples/")
	if e != nil {
		return nil, e
	}
	return append(common, items...), nil
}

func nativePair(tmp, platform string) ([]artifact.File, error) {
	var pair []artifact.File
	for _, name := range []string{"adapt", "ouroboros"} {
		dst := filepath.Join(tmp, platform+"-"+releaseFile(platform, name))
		if e := buildCommand(platform, dst, name); e != nil {
			return nil, e
		}
		if e := validateCommand(platform, dst, name); e != nil {
			return nil, e
		}
		raw, e := os.ReadFile(dst)
		if e != nil {
			return nil, e
		}
		pair = append(pair, artifact.File{Name: releaseFile(platform, name), Mode: 0755, Data: raw})
	}
	return pair, nil
}

func smoke(tmp, host string) error {
	adapter := filepath.Join(tmp, host+"-"+releaseFile(host, "adapt"))
	binary := filepath.Join(tmp, host+"-"+releaseFile(host, "ouroboros"))
	a, e := exec.Command(adapter, "-version").Output()
	if e != nil || strings.TrimSpace(string(a)) != "Ouroboros Adapt v0.2.2" {
		return errors.New("unexpected adapter version")
	}
	b, e := exec.Command(binary, "version").Output()
	if e != nil || !strings.HasPrefix(string(b), "Ouroboros v0.6.0") {
		return errors.New("unexpected service version")
	}
	dest := filepath.Join(tmp, "preview")
	if e = exec.Command(adapter, "-input", "examples/adapt/mine-branches.csv", "-out", dest).Run(); e != nil {
		return e
	}
	for _, branch := range []string{"flow-01", "flow-02"} {
		path := filepath.Join(dest, branch, "scenario.json")
		if e = exec.Command(binary, "check", "-scenario", path).Run(); e != nil {
			return e
		}
	}
	return nil
}

func runAdaptive(out string, all bool) error {
	tmp, e := os.MkdirTemp("", "ouroboros-adaptive-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(tmp)
	host := runtime.GOOS + "-" + runtime.GOARCH
	local, e := nativePair(tmp, host)
	if e != nil {
		return e
	}
	common, e := adaptiveFiles(tmp)
	if e != nil {
		return e
	}
	if e = smoke(tmp, host); e != nil {
		return e
	}
	list := []string{host}
	if all {
		list = targets
	}
	if e = os.Mkdir(out, 0755); e != nil {
		return e
	}
	var checks strings.Builder
	for _, platform := range list {
		pair := local
		if platform != host {
			pair, e = nativePair(tmp, platform)
			if e != nil {
				return e
			}
		}
		name := "Ouroboros-adaptive-v0.2.2-" + platform
		desc := fmt.Sprintf("%s\nOuroboros Adapt v0.2.2\nOuroboros v0.6.0\n%s\nCGO_ENABLED=0\n", name, runtime.Version())
		for _, f := range pair {
			desc += fmt.Sprintf("%s  %s\n", checksum(f.Data), f.Name)
		}
		files := append(pair, artifact.Regular("BUILD.txt", []byte(desc)))
		body, e := packWithChecks(append(files, common...))
		if e != nil {
			return e
		}
		if e = os.WriteFile(filepath.Join(out, name+".zip"), body, 0644); e != nil {
			return e
		}
		fmt.Fprintf(&checks, "%s  %s.zip\n", checksum(body), name)
		fmt.Println(name)
	}
	return os.WriteFile(filepath.Join(out, "SHA256SUMS"), []byte(checks.String()), 0644)
}
