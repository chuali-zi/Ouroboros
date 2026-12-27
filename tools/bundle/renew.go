package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/renew"
	"github.com/chuali-zi/Ouroboros/internal/renewio"
	"github.com/chuali-zi/Ouroboros/tools/internal/artifact"
	"github.com/chuali-zi/Ouroboros/tools/renew/desk"
)

// Reuse only the samples that pass the same pinned catalog check as the
// WebAssembly desk. The baseline always comes from the in-memory generator.
func renewalExamples(disk fs.FS) ([]artifact.File, error) {
	source, e := fs.Sub(disk, "examples")
	if e != nil {
		return nil, e
	}
	items, e := desk.Load(source)
	if e != nil {
		return nil, e
	}
	r, base, e := renew.Run(items[0], nil, renew.Options{})
	if e != nil || !r.Exportable || r.CandidateSHA != "e047573b1964a66dd712ad5f0b2a33b55808b340b969953f591c28a1344270bd" {
		return nil, errors.New("unexpected synthetic baseline")
	}
	archive, e := renewio.Pack(base)
	if e != nil {
		return nil, e
	}
	return []artifact.File{
		artifact.Regular("examples/renew/mine-baseline.zip", archive),
		artifact.Regular("examples/renew/mine-limited.csv", items[3]),
		artifact.Regular("examples/intake/mine-sequence.csv", items[4]),
		artifact.Regular("examples/intake/mine-time.csv", items[5]),
		artifact.Regular("examples/intake/mine-codes.csv", items[6]),
		artifact.Regular("examples/intake/mine-mapping.json", items[7]),
		artifact.Regular("examples/intake/mine-nine.csv", items[8]),
		artifact.Regular("examples/intake/mine-twelve.csv", items[9]),
		artifact.Regular("examples/intake/mine-private.csv", items[10]),
	}, nil
}

func smokeRenew(tmp, host string, examples []artifact.File) error {
	exe := filepath.Join(tmp, host+"-"+releaseFile(host, "renew"))
	hand := filepath.Join(tmp, host+"-"+releaseFile(host, "rotation"))
	failed := errors.New("host batch comparison differs from the pinned synthetic files")
	if v, e := exec.Command(exe, "-version").Output(); e != nil || strings.TrimSpace(string(v)) != "Ouroboros Renew v0.4.0" {
		return failed
	}
	zip := filepath.Join(tmp, "old.zip")
	if os.WriteFile(zip, examples[0].Data, 0600) != nil {
		return failed
	}
	// Supply the demo through the same stdin as an authorized local export.
	check := func(base, dest, status string, input []byte, other ...string) (renew.Report, error) {
		args := []string{"-json", "-input", "-", "-out", dest}
		if base != "" {
			args = append(args, "-base", base)
		}
		cmd := exec.Command(exe, append(args, other...)...)
		cmd.Stdin = bytes.NewReader(input)
		raw, e := cmd.Output()
		if status == "review" {
			var exit *exec.ExitError
			if !errors.As(e, &exit) || exit.ExitCode() != 3 {
				return renew.Report{}, failed
			}
			if _, err := os.Lstat(dest); !os.IsNotExist(err) {
				return renew.Report{}, failed
			}
		} else if e != nil {
			return renew.Report{}, failed
		}
		var r renew.Report
		if json.Unmarshal(raw, &r) != nil || r.Status != status || r.Exportable != (status != "review") {
			return renew.Report{}, failed
		}
		return r, nil
	}
	for _, base := range []string{zip, filepath.Join(tmp, "preview")} {
		r, e := check(base, filepath.Join(tmp, "must-not-exist"), "review", examples[1].Data)
		if e != nil || len(r.Matches) != 2 || r.Matches[0].Verdict != "missing" || r.Matches[1].From != 2 || r.Matches[1].To != 1 {
			return failed
		}
	}
	a, b := filepath.Join(tmp, "events1"), filepath.Join(tmp, "events2")
	first, e := check("", a, "initial", examples[2].Data, "-events")
	if e != nil {
		return e
	}
	second, e := check(a, b, "same", examples[3].Data, "-events", "-expect", first.CandidateSHA)
	if e != nil || second.CandidateSHA != first.CandidateSHA {
		return failed
	}
	profile := filepath.Join(tmp, "book.json")
	if e = os.WriteFile(profile, examples[5].Data, 0600); e != nil {
		return e
	}
	c := filepath.Join(tmp, "events3")
	third, e := check(a, c, "same", examples[4].Data, "-events", "-mapping", profile, "-expect", first.CandidateSHA)
	if e != nil || third.CandidateSHA != first.CandidateSHA || third.Source != "events" {
		return failed
	}
	for _, k := range []string{"scenario.json", "review.json"} {
		x, e := os.ReadFile(filepath.Join(a, k))
		if e != nil {
			return e
		}
		y, e := os.ReadFile(filepath.Join(b, k))
		if e != nil || !bytes.Equal(x, y) {
			return failed
		}
		z, e := os.ReadFile(filepath.Join(c, k))
		if e != nil || !bytes.Equal(x, z) {
			return failed
		}
	}
	// The complete files agree. Only single-order sensitivity separates
	// these two event samples. Ensure the native command withholds the
	// first export and can still carry the stable one across a ZIP.
	stableName := filepath.Join(tmp, "sufficient.zip")
	stable, e := check("", stableName, "initial", examples[7].Data, "-events", "-sensitivity", "-zip")
	if e != nil || stable.Sensitivity == nil || stable.Sensitivity.State != "stable" || stable.CandidateSHA != "ab5d64365fe6f64171f68827257ac7caa035bfa4ea71a6c7d27a56f61098bd59" {
		return failed
	}
	held, e := check(stableName, filepath.Join(tmp, "must-not-export.zip"), "review", examples[6].Data, "-events", "-sensitivity", "-zip", "-expect", stable.CandidateSHA)
	if e != nil || held.Sensitivity == nil || held.Sensitivity.State != "changed" || !held.Sensitivity.Paths || !held.Sensitivity.Shifts || held.CandidateSHA != stable.CandidateSHA {
		return failed
	}
	// Minimize a synthetically wide table, preserving distinct local
	// partitions. No customer fields or extra reports belong in a ZIP.
	cleanName := filepath.Join(tmp, "private-columns-omitted.zip")
	clean, e := check(stableName, cleanName, "same", examples[8].Data, "-events", "-minimize", "-sensitivity", "-zip")
	if e != nil || clean.Minimization == nil || !clean.Minimization.People || !clean.Minimization.Contact || !clean.Minimization.Notes || !clean.Minimization.LocalKeys || clean.Sensitivity == nil || clean.Sensitivity.State != "stable" || clean.CandidateSHA != stable.CandidateSHA {
		return failed
	}
	x, e1 := os.ReadFile(stableName)
	y, e2 := os.ReadFile(cleanName)
	if e1 != nil || e2 != nil || !bytes.Equal(x, y) {
		return failed
	}
	return smokeHandover(hand, filepath.Join(b, "scenario.json"), filepath.Join(b, "review.json"))
}

// In the full native bundle the previous command guides stay available.
// Keep links relative to the actual directory structure without changing
// any of the older archived editions.
func addRenewal(tmp, host string, common []artifact.File) ([]artifact.File, error) {
	examples, e := renewalExamples(os.DirFS("."))
	if e != nil {
		return nil, e
	}
	if e = smokeRenew(tmp, host, examples); e != nil {
		return nil, e
	}
	page, e := buildPage(tmp, "renew", "renew.html")
	if e != nil {
		return nil, e
	}
	for i := range common {
		if common[i].Name == "README.md" {
			common[i].Name = "observe.md"
		}
	}
	intro, e := os.ReadFile("docs/renew-quickstart.md")
	if e != nil {
		return nil, e
	}
	common = append(common, page, artifact.Regular("README.md", intro))
	for _, name := range []string{"docs/intake.md", "docs/renew-desk.md", "docs/mapping.md", "docs/sensitivity.md", "docs/minimize.md"} {
		b, e := os.ReadFile(name)
		if e != nil {
			return nil, e
		}
		text := strings.NewReplacer(
			"(../examples/adapt/", "(../examples/",
			"(field-assessment.md)", "(../field-assessment.md)",
			"(renew.md)", "(../README.md)",
			"(adapt.md)", "(../adaptive-quickstart.md)",
			"[入口词表](../internal/intake/catalog.go)", "完整源码中的入口词表",
		).Replace(string(b))
		common = append(common, artifact.Regular(name, []byte(text)))
	}
	return append(common, examples...), nil
}
