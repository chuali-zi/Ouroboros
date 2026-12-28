// Command verify reconstructs the checked-in engineering and experiment
// summaries from local data. It never starts the model runtime. Run from the
// repository root. Every subprocess is part of this checkout or the Go SDK.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func command(ctx context.Context, dir string, args ...string) ([]byte, error) {
	name := "go"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	cmd := exec.CommandContext(ctx, filepath.Join(runtime.GOROOT(), "bin", name), args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOWORK=off", "GOPROXY=off", "GOSUMDB=off", "GOFLAGS=")
	cmd.Stderr = os.Stderr
	b, e := cmd.Output()
	if e != nil {
		if len(b) > 0 {
			_, _ = os.Stderr.Write(b)
		}
		return nil, fmt.Errorf("go %s: %w", strings.Join(args, " "), e)
	}
	return b, nil
}

func logs(study string, required int) ([]string, error) {
	list, err := filepath.Glob(filepath.Join("lab", "results", study, "*.jsonl"))
	if err != nil {
		return nil, err
	}
	if len(list) == 0 || required > 0 && len(list) != required {
		return nil, fmt.Errorf("invalid %s log count %d", study, len(list))
	}
	for i, p := range list {
		path, err := filepath.Rel("lab", p)
		if err != nil {
			return nil, err
		}
		list[i] = filepath.ToSlash(path)
	}
	return list, nil
}

func same(name string, got, want []byte) error {
	if bytes.Equal(got, want) {
		return nil
	}
	x, y := bytes.Split(got, []byte("\n")), bytes.Split(want, []byte("\n"))
	line := 1
	for line <= min(len(x), len(y)) && bytes.Equal(x[line-1], y[line-1]) {
		line++
	}
	return fmt.Errorf("%s differs at line %d", name, line)
}

func report(ctx context.Context, name string, args ...string) error {
	want, e := os.ReadFile(filepath.Join("lab", "results", name))
	if e != nil {
		return e
	}
	got, e := command(ctx, "lab", append([]string{"run"}, args...)...)
	if e != nil {
		return e
	}
	if e = same(name, got, want); e != nil {
		return e
	}
	fmt.Println("OK", name)
	return nil
}

// Check the bounded scenario search and the exact output bytes. The
// independent HTTP run for the selected rule also appears in depth.csv.
func checkPlan(ctx context.Context, dir string) error {
	selected := filepath.Join(dir, "selected.json")
	got, err := command(ctx, ".", "run", "./tools/plan", "-scenario", "lab/scenarios/archive-one.json",
		"-steps", "18", "-writes", "6", "-bytes", "24576", "-min-rounds", "4", "-min-roots", "40", "-format", "csv", "-out", selected)
	if err != nil {
		return err
	}
	want, err := os.ReadFile("lab/results/budget.csv")
	if err != nil {
		return err
	}
	if err = same("scenario budget", got, want); err != nil {
		return err
	}
	got, err = os.ReadFile(selected)
	if err != nil {
		return err
	}
	want, err = os.ReadFile("lab/scenarios/archive-three.json")
	if err != nil {
		return err
	}
	return same("scenario selection", got, want)
}

// Recompile the local adapter, consume the pinned fixtures, and verify both
// the synthetic HTTP exercises and their per-session rows.
func checkAdapted(ctx context.Context, binary string) error {
	adapter := filepath.Join(filepath.Dir(binary), "adapt"+filepath.Ext(binary))
	rows := filepath.Join(filepath.Dir(binary), "adapted.csv")
	if _, e := command(ctx, ".", "build", "-buildvcs=false", "-trimpath", "-o", adapter, "./cmd/adapt"); e != nil {
		return e
	}
	if e := report(ctx, "adapted.md", "./cmd/baseline", "-format", "adapted", "-binary", binary, "-adapter", adapter, "-save-adapted", rows); e != nil {
		return e
	}
	got, e := os.ReadFile(rows)
	if e != nil {
		return e
	}
	want, e := os.ReadFile("lab/results/adapted.csv")
	if e != nil {
		return e
	}
	if e = same("adapted.csv", got, want); e != nil {
		return e
	}
	renew := filepath.Join(filepath.Dir(binary), "renew"+filepath.Ext(binary))
	if _, e = command(ctx, ".", "build", "-buildvcs=false", "-trimpath", "-o", renew, "./cmd/renew"); e != nil {
		return e
	}
	if _, e = command(ctx, "lab", "run", "./cmd/renewcheck", "-binary", renew, "-adapter", adapter, "-check"); e != nil {
		return e
	}
	fmt.Println("OK renewcheck.csv + renewcheck.md")
	if _, e = command(ctx, "lab", "run", "./cmd/mapcheck", "-binary", renew, "-check"); e != nil {
		return e
	}
	fmt.Println("OK mapcheck.csv + mapcheck.md")
	if _, e = command(ctx, "lab", "run", "./cmd/subsets", "-binary", renew, "-check"); e != nil {
		return e
	}
	fmt.Println("OK subsets.csv + subsets.md")
	// Both omission tables describe exactly the same 317 invocations.
	// Keep this exhaustive check to one traversal of the trusted fixtures.
	pairRows := filepath.Join(filepath.Dir(binary), "paircheck.csv")
	if e = report(ctx, "paircheck.md", "./cmd/paircheck", "-binary", renew, "-save-csv", pairRows); e != nil {
		return e
	}
	if got, e = os.ReadFile(pairRows); e != nil {
		return e
	}
	if want, e = os.ReadFile("lab/results/paircheck.csv"); e != nil {
		return e
	}
	if e = same("paircheck.csv", got, want); e != nil {
		return e
	}
	fmt.Println("OK paircheck.csv")
	if e = report(ctx, "minimize-cost.md", "./cmd/fitcost", "-minimize", "results/minimize-cost.txt"); e != nil {
		return e
	}
	if e = report(ctx, "mincheck.csv", "./cmd/mincheck", "-binary", renew, "-csv"); e != nil {
		return e
	}
	if e = report(ctx, "mincheck.md", "./cmd/mincheck", "-binary", renew); e != nil {
		return e
	}
	if e = report(ctx, "dropcheck.csv", "./cmd/dropcheck", "-binary", renew, "-csv"); e != nil {
		return e
	}
	if e = report(ctx, "dropcheck.md", "./cmd/dropcheck", "-binary", renew); e != nil {
		return e
	}
	if e = report(ctx, "sensitivity-cost.md", "./cmd/fitcost", "-sensitivity", "results/sensitivity-cost.txt"); e != nil {
		return e
	}
	if e = report(ctx, "mapping-cost.md", "./cmd/fitcost", "-mapping", "results/mapping-cost.txt"); e != nil {
		return e
	}
	if e = report(ctx, "renew-cost.md", "./cmd/fitcost", "-renew", "results/renew-cost.txt"); e != nil {
		return e
	}
	if e = report(ctx, "adapt-cost.md", "./cmd/fitcost", "results/adapt-cost.txt"); e != nil {
		return e
	}
	if _, e = command(ctx, "lab", "run", "./cmd/fitmatrix", "-adapter", adapter, "-check"); e != nil {
		return e
	}
	fmt.Println("OK fitmatrix.csv + fitmatrix.md")
	if _, e = command(ctx, "lab", "run", "./cmd/numbering", "-adapter", adapter, "-check"); e != nil {
		return e
	}
	fmt.Println("OK numbering.csv + numbering.md")
	if _, e = command(ctx, "lab", "run", "./cmd/fitguards", "-adapter", adapter, "-check"); e != nil {
		return e
	}
	fmt.Println("OK fitguards.csv + fitguards.md")
	rotation := filepath.Join(filepath.Dir(binary), "rotation"+filepath.Ext(binary))
	if _, e = command(ctx, ".", "build", "-buildvcs=false", "-trimpath", "-o", rotation, "./cmd/rotation"); e != nil {
		return e
	}
	if _, e = command(ctx, "lab", "run", "./cmd/rotcheck", "-adapter", adapter, "-binary", rotation, "-check"); e != nil {
		return e
	}
	fmt.Println("OK rotcheck.csv + rotcheck.md")
	if e = report(ctx, "rotation-cost.md", "./cmd/rotcost", "results/rotation-cost.txt"); e != nil {
		return e
	}
	if _, e = command(ctx, "lab", "run", "./cmd/toolcheck", "-adapter", adapter, "-binary", rotation, "-check"); e != nil {
		return e
	}
	fmt.Println("OK toolcheck.md")
	observer := filepath.Join(filepath.Dir(binary), "observe"+filepath.Ext(binary))
	if _, e = command(ctx, ".", "build", "-buildvcs=false", "-trimpath", "-o", observer, "./cmd/observe"); e != nil {
		return e
	}
	if e = report(ctx, "observecheck.md", "./cmd/observecheck", "-adapter", adapter, "-binary", rotation, "-observer", observer); e != nil {
		return e
	}
	return nil
}

func verify(ctx context.Context, engineering bool) error {
	raw, e := os.ReadFile("config/workshop.json")
	if e != nil {
		return errors.New("run from the Ouroboros source root")
	}
	frozen, e := os.ReadFile("lab/fixtures/workshop-v4.json")
	if e != nil {
		return e
	}
	if e = same("current scenario and frozen v4", raw, frozen); e != nil {
		return e
	}
	example, e := os.ReadFile("tools/cycles/deep.json")
	if e != nil {
		return e
	}
	reference, e := os.ReadFile("lab/scenarios/archive-deep.json")
	if e != nil {
		return e
	}
	if e = same("deep cycle demo and lab input", example, reference); e != nil {
		return e
	}
	if e = checkInputs(os.DirFS("lab")); e != nil {
		return e
	}
	fmt.Println("OK experiment inputs")
	for _, m := range []string{".", "lab", "research"} {
		if _, e = command(ctx, m, "test", "-count=1", "./..."); e != nil {
			return e
		}
		if _, e = command(ctx, m, "vet", "./..."); e != nil {
			return e
		}
		fmt.Println("OK test + vet", m)
	}
	b, e := command(ctx, "research", "run", "./cmd/review", "-check")
	if e != nil {
		return e
	}
	fmt.Print(string(b))
	dir, e := os.MkdirTemp(".", ".verify-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	if e = checkPlan(ctx, dir); e != nil {
		return e
	}
	fmt.Println("OK scenario budget and selected JSON")
	exe := "ouroboros"
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	binary, e := filepath.Abs(filepath.Join(dir, exe))
	if e != nil {
		return e
	}
	if _, e = command(ctx, ".", "build", "-buildvcs=false", "-trimpath", "-o", binary, "./cmd/ouroboros"); e != nil {
		return e
	}
	if e = checkAdapted(ctx, binary); e != nil {
		return e
	}
	fmt.Println("OK adapted.csv")
	relay := filepath.Join(filepath.Dir(binary), "relay"+filepath.Ext(exe))
	if _, e = command(ctx, ".", "build", "-buildvcs=false", "-trimpath", "-o", relay, "./tools/relay"); e != nil {
		return e
	}
	if e = report(ctx, "relay.md", "./cmd/relay", "-binary", relay); e != nil {
		return e
	}
	if e = report(ctx, "inventory.md", "./cmd/inventory", "-binary", binary, "-scenario", "fixtures/workshop-v4.json"); e != nil {
		return e
	}
	if e = report(ctx, "census-v4.md", "./cmd/census", "-binary", binary); e != nil {
		return e
	}
	for _, kind := range []string{"md", "csv"} {
		if e = report(ctx, "baseline."+kind, "./cmd/baseline", "-binary", binary, "-format", kind); e != nil {
			return e
		}
	}
	for _, format := range []struct{ file, mode string }{{"depth.md", "depth"}, {"depth.csv", "depth-csv"}} {
		if e = report(ctx, format.file, "./cmd/baseline", "-binary", binary, "-format", format.mode); e != nil {
			return e
		}
	}
	if e = report(ctx, "rounds-v6.md", "./cmd/rounds", "-binary", binary, "-report", "results/rounds-v6.jsonl"); e != nil {
		return e
	}
	for _, name := range []string{"observer", "observer-v6"} {
		if e = report(ctx, name+".md", "./cmd/baseline", "-observer-report", "results/"+name+".csv"); e != nil {
			return e
		}
	}
	for _, run := range []struct {
		group, command string
		n              int
	}{{"service", "stability", 6}, {"fit", "fitreport", 3}} {
		for _, suffix := range []string{"prefix", "restart"} {
			name := run.group + "-" + suffix
			paths, err := logs(name, run.n)
			if err != nil {
				return err
			}
			if err = report(ctx, name+".md", append([]string{"./cmd/" + run.command, "-partial"}, paths...)...); err != nil {
				return err
			}
		}
	}
	data, e := logs("stability", 0)
	if e != nil {
		return e
	}
	if e = report(ctx, "stability.md", append([]string{"./cmd/stability"}, data...)...); e != nil {
		return e
	}
	if engineering {
		return nil
	}
	for _, spec := range []struct {
		study, tool, option string
		formats             []string
	}{
		{"choice", "report", "-format", []string{"md", "csv"}},
		{"reading", "reading", "-report", []string{"md", "csv"}},
		{"decision", "decision", "-report", []string{"md"}},
		{"workflow", "workflow", "-report", []string{"md"}},
		{"feedback", "feedback", "-report", []string{"md"}},
		{"routing", "routing", "-report", []string{"md"}},
		{"chain", "chain", "-report", []string{"md"}},
	} {
		files, e := logs(spec.study, 3)
		if e != nil {
			return e
		}
		for _, kind := range spec.formats {
			args := []string{"./cmd/" + spec.tool, "-binary", binary, spec.option}
			if spec.study == "choice" || spec.study == "reading" {
				args = append(args, kind)
			}
			if e = report(ctx, spec.study+"."+kind, append(args, files...)...); e != nil {
				return e
			}
		}
	}
	files, e := logs("contextfit", 3)
	if e != nil {
		return e
	}
	adapter := filepath.Join(filepath.Dir(binary), "adapt"+filepath.Ext(binary))
	if e = report(ctx, "contextfit.md", append([]string{"./cmd/contextfit", "-adapter", adapter, "-report"}, files...)...); e != nil {
		return e
	}
	if _, e = command(ctx, "lab", "run", "./cmd/contextboard", "-check"); e != nil {
		return e
	}
	fmt.Println("OK contextfit paired review")
	files, e = logs("handover", 3)
	if e != nil {
		return e
	}
	rotation := filepath.Join(filepath.Dir(binary), "rotation"+filepath.Ext(binary))
	if e = report(ctx, "handover.md", append([]string{"./cmd/handover", "-binary", rotation, "-adapter", adapter, "-report"}, files...)...); e != nil {
		return e
	}
	if _, e = command(ctx, "lab", "run", "./cmd/handoverboard", "-check"); e != nil {
		return e
	}
	fmt.Println("OK handover paired review")
	if _, e = command(ctx, "lab", "run", "./cmd/compare", "-check"); e != nil {
		return e
	}
	fmt.Println("OK four paired studies")
	return nil
}
func main() {
	engineering := flag.Bool("engineering", false, "skip model experiment report reconstruction")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if e := verify(ctx, *engineering); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
