package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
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
		{"docs/rotation.md", "rotation.md"},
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

func nativePrograms(tmp, platform string, observed, withRenew bool) ([]artifact.File, error) {
	var programs []artifact.File
	names := []string{"adapt", "ouroboros", "rotation"}
	if observed {
		names = append(names, "observe")
	}
	if withRenew {
		names = append(names, "renew")
	}
	for _, name := range names {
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
		programs = append(programs, artifact.File{Name: releaseFile(platform, name), Mode: 0755, Data: raw})
	}
	return programs, nil
}

func smoke(tmp, host string) error {
	adapter := filepath.Join(tmp, host+"-"+releaseFile(host, "adapt"))
	binary := filepath.Join(tmp, host+"-"+releaseFile(host, "ouroboros"))
	hand := filepath.Join(tmp, host+"-"+releaseFile(host, "rotation"))
	if v, e := exec.Command(hand, "-version").Output(); e != nil || strings.TrimSpace(string(v)) != "Ouroboros Rotation v0.1.0" {
		return errors.New("unexpected handover version")
	}
	a, e := exec.Command(adapter, "-version").Output()
	if e != nil || strings.TrimSpace(string(a)) != "Ouroboros Adapt v0.4.0" {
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
		if e = smokeHandover(hand, path, filepath.Join(dest, branch, "review.json")); e != nil {
			return e
		}
	}
	return nil
}

// Test the actual host executable and a paired export before archiving.
// An initialized notification must not produce a fourth response.
func smokeHandover(hand, scenario, review string) error {
	cmd := exec.Command(hand, "-mcp", "-scenario", scenario, "-review", review)
	cmd.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"release-check","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"handover_decide","arguments":{"step":1,"slot":1,"action":"advance"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"handover_stop"}}
`)
	out, e := cmd.Output()
	if e != nil {
		return e
	}
	lines := bytes.Split(bytes.TrimSpace(out), []byte{'\n'})
	bad := errors.New("handover executable failed the local protocol check")
	if len(lines) != 3 {
		return bad
	}
	for i, line := range lines {
		var r struct {
			ID     int
			Result struct {
				ProtocolVersion   string
				IsError           bool
				StructuredContent struct {
					Status string
					View   struct{ Step int }
				}
			}
		}
		if json.Unmarshal(line, &r) != nil || r.ID != i+1 || r.Result.IsError {
			return bad
		}
		if i == 0 {
			if r.Result.ProtocolVersion != "2025-11-25" {
				return bad
			}
			continue
		}
		x := r.Result.StructuredContent
		if x.Status != []string{"", "ok", "stopped"}[i] || x.View.Step != 1 {
			return bad
		}
	}
	return nil
}

func runAdaptive(out string, all, observed, withRenew bool) error {
	tmp, e := os.MkdirTemp("", "ouroboros-adaptive-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(tmp)
	host := runtime.GOOS + "-" + runtime.GOARCH
	local, e := nativePrograms(tmp, host, observed, withRenew)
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
	if observed {
		common, e = addObservation(tmp, host, common)
		if e != nil {
			return e
		}
	}
	if withRenew {
		common, e = addRenewal(tmp, host, common)
		if e != nil {
			return e
		}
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
		programs := local
		if platform != host {
			programs, e = nativePrograms(tmp, platform, observed, withRenew)
			if e != nil {
				return e
			}
		}
		name := "Ouroboros-adaptive-v0.4.0-" + platform
		if observed {
			name = "Ouroboros-observed-v0.1.0-" + platform
		}
		if withRenew {
			name = "Ouroboros-renew-v0.1.0-" + platform
		}
		desc := fmt.Sprintf("%s\nOuroboros Adapt v0.4.0\nOuroboros Rotation v0.1.0\nOuroboros v0.6.0\n%s\nCGO_ENABLED=0\n", name, runtime.Version())
		if observed {
			desc += "Ouroboros Observe v0.1.0\n"
		}
		if withRenew {
			desc += "Ouroboros Renew v0.1.0\n"
		}
		for _, f := range programs {
			desc += fmt.Sprintf("%s  %s\n", checksum(f.Data), f.Name)
		}
		files := append(programs, artifact.Regular("BUILD.txt", []byte(desc)))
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
