// Command ouroboros-bridge compiles pre-pentest assessments into Ouroboros v2.0
// dynamic defense artifacts (scenario.json, nginx-defense.conf, envoy-routes.json,
// defense-plan.json), diffs defense plans, and feeds live Ouroboros JSONL/OCSF
// telemetry back into Zhuying governance.json.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/bridge"
)

const version = "v2.0.0"

const usage = `ouroboros-bridge — Ouroboros v2.0 Pre-Pentest-to-Dynamic-Defense Compiler
  ouroboros-bridge compile [-bundle <file>] [-report <file>] [-generic <file>] [-out <dir>] [-strict]
  ouroboros-bridge diff -old <plan-or-dir> -new <plan-or-dir> [-json]
  ouroboros-bridge feedback -log <jsonl-or-ocsf> [-governance <file>] [-plan <plan-or-dir>] [-out <dir>]
  ouroboros-bridge version
Use a subcommand with -h for detailed flags.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, usage)
		return 0
	}

	cmd := args[0]
	switch cmd {
	case "version":
		fmt.Fprintln(stdout, "ouroboros-bridge", version, runtime.Version(), runtime.GOOS+"/"+runtime.GOARCH)
		return 0
	case "compile":
		return runCompile(args[1:], stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "feedback":
		return runFeedback(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "ouroboros-bridge: unknown command %q\n", cmd)
		return 2
	}
}

func runCompile(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("compile", flag.ContinueOnError)
	fs.SetOutput(stderr)

	bundlePath := fs.String("bundle", "", "path to zhuyin.assessment-bundle.v1 JSON")
	reportPath := fs.String("report", "", "path to zhuyin.defense-report.v1 JSON")
	genericPath := fs.String("generic", "", "path to generic findings JSON array or object")
	outDir := fs.String("out", "bridge-out", "output directory for compiled defense artifacts")
	strict := fs.Bool("strict", false, "fail with exit code 3 if TruthGate quarantines any finding")
	upstream := fs.String("upstream", "127.0.0.1:8080", "Ouroboros decoy upstream address for nginx/envoy")
	origin := fs.String("origin", "127.0.0.1:9000", "production application origin address for fail-open pass-through")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "ouroboros-bridge compile: unexpected positional arguments")
		return 2
	}

	raw, err := bridge.LoadSources(*bundlePath, *reportPath, *genericPath)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge compile: %v\n", err)
		return 2
	}

	res, err := bridge.Compile(raw, bridge.CompileOptions{
		UpstreamAddr: *upstream,
		OriginAddr:   *origin,
		Strict:       *strict,
	})
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge compile: %v\n", err)
		switch {
		case errors.Is(err, bridge.ErrStrictQuarantine):
			return 3
		case errors.Is(err, bridge.ErrScenarioCompile):
			return 4
		default:
			return 1
		}
	}

	written, err := bridge.WriteArtifacts(res, *outDir)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge compile: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "Compiled %s (%s) · world=%s · accepted=%d downgraded=%d quarantined=%d · min-cut max_flow=%d chokes=%d\n",
		res.RunID, res.Document.SourceEngine, res.CompiledWorld.ID(),
		len(res.Gate.Accepted), len(res.Gate.Downgraded), len(res.Gate.Quarantined),
		res.Cut.MaxFlow, len(res.Cut.ChokePoints))
	for _, p := range written {
		fmt.Fprintln(stdout, "  wrote:", p)
	}
	return 0
}

func runDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)

	oldPath := fs.String("old", "", "path to previous defense-plan.json or output directory")
	newPath := fs.String("new", "", "path to new defense-plan.json or output directory")
	asJSON := fs.Bool("json", false, "output diff report as JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(*oldPath) == "" || strings.TrimSpace(*newPath) == "" {
		fmt.Fprintln(stderr, "ouroboros-bridge diff: -old and -new are required")
		return 2
	}

	rep, err := bridge.DiffPlans(*oldPath, *newPath)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge diff: %v\n", err)
		return 1
	}

	if *asJSON {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "ouroboros-bridge diff: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, string(b))
	} else {
		fmt.Fprint(stdout, rep.FormatText())
	}
	return 0
}

func runFeedback(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("feedback", flag.ContinueOnError)
	fs.SetOutput(stderr)

	logPath := fs.String("log", "", "path to Ouroboros JSONL or OCSF telemetry log")
	govPath := fs.String("governance", "", "optional path to Zhuying governance.json")
	planPath := fs.String("plan", "", "optional path to defense-plan.json or compile output directory")
	outDir := fs.String("out", "feedback-out", "output directory for governance-updated.json and feedback-summary.md")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(*logPath) == "" {
		fmt.Fprintln(stderr, "ouroboros-bridge feedback: -log is required")
		return 2
	}

	sum, err := bridge.ProcessFeedback(*logPath, *govPath, *planPath)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge feedback: %v\n", err)
		return 1
	}

	written, err := bridge.WriteFeedback(sum, *outDir)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge feedback: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "Feedback processed · native=%d ocsf=%d campaigns=%d elevated=%d circuit_open=%v\n",
		sum.NativeRecords, sum.OCSFRecords, len(sum.Campaigns), len(sum.ElevatedFindingIDs), sum.CircuitBreakerTripped)
	for _, p := range written {
		fmt.Fprintln(stdout, "  wrote:", p)
	}
	return 0
}
