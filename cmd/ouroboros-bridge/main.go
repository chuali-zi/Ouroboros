// Command ouroboros-bridge compiles pre-pentest assessments into Ouroboros v8.0
// dynamic defense artifacts (scenario.json, nginx-defense.conf, envoy-routes.json,
// defense-plan.json, and optional federation-mesh.json), emits zero-refactor
// virtual-patch and active containment rules (nginx, envoy, k8s-netpol, modsec)
// via mitigate, diffs defense plans with auto-retire governance emission,
// validates compiled artifacts offline via preflight, audits policy drift and
// high-value route coverage via drift, signs and verifies HMAC-SHA256 policy
// distribution bundles via sign-bundle and verify-bundle, and feeds live
// Ouroboros JSONL/OCSF telemetry back into Zhuying governance.json.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/bridge"
	"github.com/chuali-zi/Ouroboros/internal/bundle"
	"github.com/chuali-zi/Ouroboros/internal/edge"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const version = "v8.0.0"

const usage = `ouroboros-bridge — Ouroboros v8.0.0 Pre-Pentest-to-Dynamic-Defense Compiler
  ouroboros-bridge compile [-bundle <file>] [-report <file>] [-generic <file>] [-governance <file>] [-nodes <comma-list>] [-out <dir>] [-strict]
  ouroboros-bridge mitigate -in <findings.json|policy.json> -format nginx|envoy|k8s-netpol|modsec [-verdicts <iocs.json>] [-decoy-upstream 127.0.0.1:8080] [-namespace default] [-out <file|->]
  ouroboros-bridge diff -old <plan-or-dir> -new <plan-or-dir> [-retire-out <file>] [-json]
  ouroboros-bridge preflight -dir <compiled-out> [-governance <file>] [-json]
  ouroboros-bridge drift -plan <defense-plan.json> -scenario <scenario.json> [-governance <gov.json>] [-json]
  ouroboros-bridge feedback -log <jsonl-or-ocsf> [-governance <file>] [-plan <plan-or-dir>] [-out <dir>]
  ouroboros-bridge sign-bundle -plan <plan-or-dir> -key-file <0600-key> -out <file|-> -revision <n> [-scenario <file>] [-issuer <name>] [-ttl <duration>]
  ouroboros-bridge verify-bundle -in <bundle.json> -key-file <0600-key> [-min-revision <n>] [-json]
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
	case "mitigate":
		return runMitigate(args[1:], stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "preflight":
		return runPreflight(args[1:], stdout, stderr)
	case "drift":
		return runDrift(args[1:], stdout, stderr)
	case "feedback":
		return runFeedback(args[1:], stdout, stderr)
	case "sign-bundle":
		return runSignBundle(args[1:], stdout, stderr)
	case "verify-bundle":
		return runVerifyBundle(args[1:], stdout, stderr)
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

func runMitigate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mitigate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	inPath := fs.String("in", "", "path to defense-plan.json, policy JSON, pentest findings JSON, or compiled output directory")
	format := fs.String("format", "", "target mitigation format: nginx|envoy|k8s-netpol|modsec")
	verdictsPath := fs.String("verdicts", "", "optional path to Ouroboros iocs.json (ouroboros-ioc-v1) or verdicts JSON")
	decoyUpstream := fs.String("decoy-upstream", bridge.DefaultMitigationDecoyUpstream, "Ouroboros decoy upstream host:port (default 127.0.0.1:8080)")
	namespace := fs.String("namespace", bridge.DefaultMitigationNamespace, "Kubernetes namespace (RFC 1123 DNS label) for k8s-netpol")
	outPath := fs.String("out", "-", "output file path (non-symlink atomic 0644) or - for stdout")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "ouroboros-bridge mitigate: unexpected positional arguments")
		return 2
	}
	if strings.TrimSpace(*inPath) == "" || strings.TrimSpace(*format) == "" {
		fmt.Fprintln(stderr, "ouroboros-bridge mitigate: -in and -format are required")
		return 2
	}

	var visitedUpstream, visitedNamespace bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "decoy-upstream":
			visitedUpstream = true
		case "namespace":
			visitedNamespace = true
		}
	})
	if visitedUpstream && *decoyUpstream == "" {
		fmt.Fprintln(stderr, "ouroboros-bridge mitigate: -decoy-upstream must not be empty")
		return 2
	}
	if visitedNamespace && *namespace == "" {
		fmt.Fprintln(stderr, "ouroboros-bridge mitigate: -namespace must not be empty")
		return 2
	}

	canonFormat, err := bridge.ValidateMitigationFormat(*format)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge mitigate: %v\n", err)
		return 2
	}

	input, err := bridge.LoadMitigationInputFiles(*inPath, *verdictsPath, bridge.MitigationOptions{
		DecoyUpstream: *decoyUpstream,
		Namespace:     *namespace,
		Now:           time.Now().UTC(),
	})
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge mitigate: %v\n", err)
		return 2
	}

	res, err := bridge.CompileMitigation(input, canonFormat)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge mitigate: %v\n", err)
		return 2
	}

	trimmedOut := strings.TrimSpace(*outPath)
	if trimmedOut == "" || trimmedOut == "-" {
		if _, err := stdout.Write(res.Body); err != nil {
			fmt.Fprintf(stderr, "ouroboros-bridge mitigate: write stdout: %v\n", err)
			return 1
		}
		return 0
	}

	if err := bridge.WriteMitigationFile(trimmedOut, res.Body); err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge mitigate: write %s: %v\n", trimmedOut, err)
		return 1
	}

	fmt.Fprintf(stdout, "Compiled %s mitigation · rules=%d ips=%d routes=%d tokens=%d · wrote=%s (%d bytes)\n",
		res.Format, res.RuleCount, res.BlockedIPs, res.RouteCount, res.TokenCount, trimmedOut, len(res.Body))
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

type verifyBundleOutput struct {
	Valid             bool   `json:"valid"`
	SchemaVersion     string `json:"schema_version,omitempty"`
	BundleID          string `json:"bundle_id,omitempty"`
	Revision          uint64 `json:"revision,omitempty"`
	Issuer            string `json:"issuer,omitempty"`
	KeyID             string `json:"key_id,omitempty"`
	SignatureAlg      string `json:"signature_alg,omitempty"`
	IssuedAt          string `json:"issued_at,omitempty"`
	ExpiresAt         string `json:"expires_at,omitempty"`
	HasExpiry         bool   `json:"has_expiry,omitempty"`
	PolicySHA256      string `json:"policy_sha256,omitempty"`
	ScenarioSHA256    string `json:"scenario_sha256,omitempty"`
	HasScenario       bool   `json:"has_scenario"`
	RawSHA256         string `json:"raw_sha256,omitempty"`
	VirtualPatches    int    `json:"virtual_patches,omitempty"`
	ShadowDiverts     int    `json:"shadow_diverts,omitempty"`
	PolicyTokenPrefix string `json:"policy_token_prefix,omitempty"`
	ScenarioWorldID   string `json:"scenario_world_id,omitempty"`
	ScenarioDomain    string `json:"scenario_domain,omitempty"`
	ErrorCode         string `json:"error_code,omitempty"`
	Error             string `json:"error,omitempty"`
}

func runSignBundle(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sign-bundle", flag.ContinueOnError)
	fs.SetOutput(stderr)

	planPath := fs.String("plan", "", "path to defense-plan.json or compiled output directory")
	scenarioPath := fs.String("scenario", "", "optional path to Ouroboros scenario.json")
	keyFile := fs.String("key-file", "", "path to 0600 non-symlink HMAC key file (32..128 bytes)")
	outPath := fs.String("out", "", "output signed bundle path (atomic 0644) or - for stdout")
	revision := fs.Uint64("revision", 0, "monotonic bundle revision (>= 1, required)")
	issuer := fs.String("issuer", "ouroboros-bridge", "bundle issuer identifier (1..128 printable ASCII)")
	ttl := fs.Duration("ttl", 0, "optional bundle TTL duration (>= 0; 0 = no expiry)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "ouroboros-bridge sign-bundle: unexpected positional arguments")
		return 2
	}
	if strings.TrimSpace(*planPath) == "" || strings.TrimSpace(*keyFile) == "" || strings.TrimSpace(*outPath) == "" {
		fmt.Fprintln(stderr, "ouroboros-bridge sign-bundle: -plan, -key-file, -out, and -revision are required")
		return 2
	}
	if *revision < 1 {
		fmt.Fprintln(stderr, "ouroboros-bridge sign-bundle: -revision must be >= 1")
		return 2
	}
	if *ttl < 0 {
		fmt.Fprintln(stderr, "ouroboros-bridge sign-bundle: -ttl must be >= 0")
		return 2
	}

	resolvedPlan, err := resolvePlanPath(*planPath)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge sign-bundle: invalid -plan: %v\n", err)
		return 2
	}
	policyBytes, err := readRegularFileBounded(resolvedPlan, edge.MaxPolicyBytes)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge sign-bundle: read plan: %v\n", err)
		return 2
	}
	pol, err := edge.LoadPolicyBytes(policyBytes)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge sign-bundle: invalid policy: %v\n", err)
		return 2
	}

	var scenarioBytes []byte
	var scenarioWorld *scene.World
	if trimmedScenario := strings.TrimSpace(*scenarioPath); trimmedScenario != "" {
		scenarioBytes, err = readRegularFileBounded(trimmedScenario, scene.MaxConfigBytes)
		if err != nil {
			fmt.Fprintf(stderr, "ouroboros-bridge sign-bundle: read scenario: %v\n", err)
			return 2
		}
		scenarioWorld, err = scene.Compile(scenarioBytes)
		if err != nil {
			fmt.Fprintf(stderr, "ouroboros-bridge sign-bundle: invalid scenario: %v\n", err)
			return 2
		}
	}

	key, err := bundle.LoadKeyFile(strings.TrimSpace(*keyFile))
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge sign-bundle: load key: %v\n", err)
		return 2
	}
	defer clear(key)

	b, raw, err := bundle.Sign(policyBytes, key, bundle.SignOptions{
		Revision:      *revision,
		Issuer:        *issuer,
		ScenarioBytes: scenarioBytes,
		IssuedAt:      time.Now().UTC(),
		TTL:           *ttl,
	})
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge sign-bundle: sign: %v\n", err)
		return 2
	}

	trimmedOut := strings.TrimSpace(*outPath)
	if trimmedOut == "-" {
		if _, err := stdout.Write(raw); err != nil {
			fmt.Fprintf(stderr, "ouroboros-bridge sign-bundle: write stdout: %v\n", err)
			return 2
		}
		return 0
	}

	if err := bundle.WriteFileAtomic(trimmedOut, raw, 0644); err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge sign-bundle: write %s: %v\n", trimmedOut, err)
		return 2
	}

	var extra strings.Builder
	if b.ExpiresAt != "" {
		fmt.Fprintf(&extra, " · expires=%s", b.ExpiresAt)
	}
	if scenarioWorld != nil {
		fmt.Fprintf(&extra, " · scenario_world=%s", scenarioWorld.ID())
	}
	fmt.Fprintf(stdout, "Signed %s · rev=%d · key_id=%s · issuer=%s · vpatches=%d diverts=%d%s · wrote=%s (%d bytes)\n",
		b.BundleID, b.Revision, b.KeyID, b.Issuer,
		len(pol.VirtualPatches), len(pol.ShadowDiverts), extra.String(),
		trimmedOut, len(raw))
	return 0
}

func runVerifyBundle(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-bundle", flag.ContinueOnError)
	fs.SetOutput(stderr)

	inPath := fs.String("in", "", "path to signed bundle JSON file")
	keyFile := fs.String("key-file", "", "path to 0600 non-symlink HMAC key file (32..128 bytes)")
	minRevision := fs.Uint64("min-revision", 0, "optional minimum accepted bundle revision (0 = no lower bound)")
	asJSON := fs.Bool("json", false, "output verification report as JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "ouroboros-bridge verify-bundle: unexpected positional arguments")
		return 2
	}
	if strings.TrimSpace(*inPath) == "" || strings.TrimSpace(*keyFile) == "" {
		fmt.Fprintln(stderr, "ouroboros-bridge verify-bundle: -in and -key-file are required")
		return 2
	}

	key, err := bundle.LoadKeyFile(strings.TrimSpace(*keyFile))
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge verify-bundle: load key: %v\n", err)
		return 2
	}
	defer clear(key)

	raw, err := bundle.ReadFile(strings.TrimSpace(*inPath))
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-bridge verify-bundle: read bundle: %v\n", err)
		return 2
	}

	verified, err := bundle.Verify(raw, bundle.VerifyOptions{
		Key:         key,
		Now:         time.Now().UTC(),
		MinRevision: *minRevision,
	})
	if err != nil {
		if errors.Is(err, bundle.ErrKeyInvalid) {
			fmt.Fprintf(stderr, "ouroboros-bridge verify-bundle: %v\n", err)
			return 2
		}
		rep := verifyBundleOutput{
			Valid:     false,
			ErrorCode: classifyBundleError(err),
			Error:     err.Error(),
		}
		if *asJSON {
			if werr := writeIndentedJSON(stdout, rep); werr != nil {
				fmt.Fprintf(stderr, "ouroboros-bridge verify-bundle: %v\n", werr)
				return 2
			}
		} else {
			fmt.Fprintf(stderr, "ouroboros-bridge verify-bundle: %v\n", err)
		}
		return 1
	}

	rep := verifyBundleOutput{
		Valid:          true,
		SchemaVersion:  verified.Bundle.SchemaVersion,
		BundleID:       verified.Bundle.BundleID,
		Revision:       verified.Bundle.Revision,
		Issuer:         verified.Bundle.Issuer,
		KeyID:          verified.Bundle.KeyID,
		SignatureAlg:   verified.Bundle.SignatureAlg,
		IssuedAt:       verified.Bundle.IssuedAt,
		ExpiresAt:      verified.Bundle.ExpiresAt,
		HasExpiry:      verified.HasExpiry,
		PolicySHA256:   verified.Bundle.PolicySHA256,
		ScenarioSHA256: verified.Bundle.ScenarioSHA256,
		HasScenario:    len(verified.ScenarioBytes) > 0,
		RawSHA256:      verified.RawSHA256,
	}

	pol, err := edge.LoadPolicyBytes(verified.PolicyBytes)
	if err != nil {
		rep.Valid = false
		rep.ErrorCode = "invalid_policy"
		rep.Error = fmt.Sprintf("invalid policy payload: %v", err)
		if *asJSON {
			if werr := writeIndentedJSON(stdout, rep); werr != nil {
				fmt.Fprintf(stderr, "ouroboros-bridge verify-bundle: %v\n", werr)
				return 2
			}
		} else {
			fmt.Fprintf(stderr, "ouroboros-bridge verify-bundle: %s\n", rep.Error)
		}
		return 1
	}
	rep.VirtualPatches = len(pol.VirtualPatches)
	rep.ShadowDiverts = len(pol.ShadowDiverts)
	rep.PolicyTokenPrefix = pol.TokenPrefix

	if len(verified.ScenarioBytes) > 0 {
		world, err := scene.Compile(verified.ScenarioBytes)
		if err != nil {
			rep.Valid = false
			rep.ErrorCode = "invalid_scenario"
			rep.Error = fmt.Sprintf("invalid scenario payload: %v", err)
			if *asJSON {
				if werr := writeIndentedJSON(stdout, rep); werr != nil {
					fmt.Fprintf(stderr, "ouroboros-bridge verify-bundle: %v\n", werr)
					return 2
				}
			} else {
				fmt.Fprintf(stderr, "ouroboros-bridge verify-bundle: %s\n", rep.Error)
			}
			return 1
		}
		rep.ScenarioWorldID = world.ID()
		rep.ScenarioDomain = world.Domain()
	}

	if *asJSON {
		if err := writeIndentedJSON(stdout, rep); err != nil {
			fmt.Fprintf(stderr, "ouroboros-bridge verify-bundle: %v\n", err)
			return 2
		}
		return 0
	}

	var extra strings.Builder
	if rep.HasExpiry {
		fmt.Fprintf(&extra, " · expires=%s", rep.ExpiresAt)
	}
	if rep.HasScenario {
		fmt.Fprintf(&extra, " · scenario_world=%s", rep.ScenarioWorldID)
	}
	fmt.Fprintf(stdout, "OK · bundle=%s · rev=%d · key_id=%s · issuer=%s · issued=%s%s · vpatches=%d diverts=%d · policy_sha256=%s\n",
		rep.BundleID, rep.Revision, rep.KeyID, rep.Issuer, rep.IssuedAt, extra.String(),
		rep.VirtualPatches, rep.ShadowDiverts, rep.PolicySHA256)
	return 0
}

func classifyBundleError(err error) string {
	switch {
	case errors.Is(err, bundle.ErrSignatureInvalid):
		return "signature_invalid"
	case errors.Is(err, bundle.ErrDigestMismatch):
		return "digest_mismatch"
	case errors.Is(err, bundle.ErrExpired):
		return "expired"
	case errors.Is(err, bundle.ErrRollback):
		return "rollback"
	case errors.Is(err, bundle.ErrKeyInvalid):
		return "key_invalid"
	case errors.Is(err, bundle.ErrInvalidBundle):
		return "invalid_bundle"
	default:
		return "verification_failed"
	}
}

func writeIndentedJSON(w io.Writer, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("encode JSON: %w", err)
	}
	if _, err := w.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("write stdout: %w", err)
	}
	return nil
}

func resolvePlanPath(planPath string) (string, error) {
	trimmed := strings.TrimSpace(planPath)
	if trimmed == "" {
		return "", errors.New("plan path is empty")
	}
	info, err := os.Lstat(trimmed)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%q must not be a symlink", trimmed)
	}
	if info.IsDir() {
		return filepath.Join(trimmed, "defense-plan.json"), nil
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%q must be a regular file or directory", trimmed)
	}
	return trimmed, nil
}

func readRegularFileBounded(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%q must not be a symlink", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q must be a regular file", path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%q exceeds %d byte limit", path, maxBytes)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Size() > maxBytes {
		return nil, fmt.Errorf("%q changed while opening", path)
	}

	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("%q exceeds %d byte limit", path, maxBytes)
	}
	return b, nil
}
