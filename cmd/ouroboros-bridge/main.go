// Command ouroboros-bridge compiles pre-pentest assessments into Ouroboros v5.3
// dynamic defense artifacts (scenario.json, nginx-defense.conf, envoy-routes.json,
// defense-plan.json, and optional federation-mesh.json), diffs defense plans with
// auto-retire governance emission, validates compiled artifacts offline via
// preflight, audits policy drift and high-value route coverage via drift, and
// feeds live Ouroboros JSONL/OCSF telemetry back into Zhuying governance.json.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/bridge"
	"github.com/chuali-zi/Ouroboros/internal/edge"
)

const version = "v5.3.0"

const usage = `ouroboros-bridge — Ouroboros v5.3.0 Pre-Pentest-to-Dynamic-Defense Compiler
  ouroboros-bridge compile [-bundle <file>] [-report <file>] [-generic <file>] [-governance <file>] [-nodes <comma-list>] [-out <dir>] [-strict]
  ouroboros-bridge diff -old <plan-or-dir> -new <plan-or-dir> [-retire-out <file>] [-json]
  ouroboros-bridge preflight -dir <compiled-out> [-governance <file>] [-json]
  ouroboros-bridge drift -plan <defense-plan.json> -scenario <scenario.json> [-governance <gov.json>] [-json]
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
	case "preflight":
		return runPreflight(args[1:], stdout, stderr)
	case "drift":
		return runDrift(args[1:], stdout, stderr)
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
	govPath := fs.String("governance", "", "optional path to Zhuying governance.json for auto-retire")
	nodesRaw := fs.String("nodes", "", "optional comma-separated node IDs to emit federation-mesh.json (max 16)")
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

	nodes, err := bridge.ParseMeshNodes(*nodesRaw)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge compile: invalid -nodes: %v\n", err)
		return 2
	}

	raw, err := bridge.LoadSources(*bundlePath, *reportPath, *genericPath)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge compile: %v\n", err)
		return 2
	}

	res, err := bridge.Compile(raw, bridge.CompileOptions{
		UpstreamAddr:   *upstream,
		OriginAddr:     *origin,
		GovernancePath: *govPath,
		Nodes:          nodes,
		Strict:         *strict,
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

	if len(res.Retired) > 0 {
		var activeAccepted, activeDowngraded int
		for _, f := range res.Document.Findings {
			if f.Disposition == bridge.DispositionDowngraded {
				activeDowngraded++
			} else {
				activeAccepted++
			}
		}
		fmt.Fprintf(stdout, "Compiled %s (%s) · world=%s · accepted=%d downgraded=%d quarantined=%d retired=%d · min-cut max_flow=%d chokes=%d\n",
			res.RunID, res.Document.SourceEngine, res.CompiledWorld.ID(),
			activeAccepted, activeDowngraded, len(res.Gate.Quarantined), len(res.Retired),
			res.Cut.MaxFlow, len(res.Cut.ChokePoints))
	} else {
		fmt.Fprintf(stdout, "Compiled %s (%s) · world=%s · accepted=%d downgraded=%d quarantined=%d · min-cut max_flow=%d chokes=%d\n",
			res.RunID, res.Document.SourceEngine, res.CompiledWorld.ID(),
			len(res.Gate.Accepted), len(res.Gate.Downgraded), len(res.Gate.Quarantined),
			res.Cut.MaxFlow, len(res.Cut.ChokePoints))
	}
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
	retireOut := fs.String("retire-out", "", "optional path to write or merge auto-retire governance.json for removed findings")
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

	retiredWritten := -1
	if strings.TrimSpace(*retireOut) != "" {
		n, err := bridge.WriteRetireGovernance(rep, *retireOut, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(stderr, "ouroboros-bridge diff: %v\n", err)
			return 1
		}
		retiredWritten = n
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
		if retiredWritten >= 0 {
			fmt.Fprintf(stdout, "Wrote auto-retire governance (%d retired finding(s)): %s\n", retiredWritten, *retireOut)
		}
	}
	return 0
}

func runPreflight(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("preflight", flag.ContinueOnError)
	fs.SetOutput(stderr)

	dir := fs.String("dir", "", "path to compiled ouroboros-bridge artifact directory")
	govPath := fs.String("governance", "", "optional path to Zhuying governance.json")
	asJSON := fs.Bool("json", false, "output preflight report as JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(*dir) == "" {
		fmt.Fprintln(stderr, "ouroboros-bridge preflight: -dir is required")
		return 2
	}

	rep, err := bridge.PreflightDir(*dir, bridge.PreflightOptions{
		GovernancePath: *govPath,
		PolicyValidator: func(raw []byte) (int, int, string, error) {
			pol, err := edge.LoadPolicyBytes(raw)
			if err != nil {
				return 0, 0, "", err
			}
			return len(pol.VirtualPatches), len(pol.ShadowDiverts), pol.TokenPrefix, nil
		},
		Now: time.Now().UTC(),
	})
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge preflight: %v\n", err)
		return 1
	}

	if *asJSON {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "ouroboros-bridge preflight: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, string(b))
	} else {
		fmt.Fprint(stdout, rep.FormatText())
	}

	if !rep.Passed {
		return 1
	}
	return 0
}

func runDrift(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("drift", flag.ContinueOnError)
	fs.SetOutput(stderr)

	planPath := fs.String("plan", "", "path to defense-plan.json or compiled output directory")
	scenarioPath := fs.String("scenario", "", "path to Ouroboros scenario.json")
	govPath := fs.String("governance", "", "optional path to Zhuying governance.json")
	asJSON := fs.Bool("json", false, "output policy drift report as JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "ouroboros-bridge drift: unexpected positional arguments")
		return 2
	}
	if strings.TrimSpace(*planPath) == "" || strings.TrimSpace(*scenarioPath) == "" {
		fmt.Fprintln(stderr, "ouroboros-bridge drift: -plan and -scenario are required")
		return 2
	}

	rep, err := bridge.AnalyzeDrift(*planPath, *scenarioPath, bridge.DriftOptions{
		GovernancePath: *govPath,
		Now:            time.Now().UTC(),
	})
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge drift: %v\n", err)
		return 2
	}

	if *asJSON {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "ouroboros-bridge drift: encode JSON: %v\n", err)
			return 2
		}
		if _, err := stdout.Write(buf.Bytes()); err != nil {
			fmt.Fprintf(stderr, "ouroboros-bridge drift: write stdout: %v\n", err)
			return 2
		}
	} else {
		if _, err := io.WriteString(stdout, rep.FormatText()); err != nil {
			fmt.Fprintf(stderr, "ouroboros-bridge drift: write stdout: %v\n", err)
			return 2
		}
	}

	if rep.HasCriticalDrift {
		return 1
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
