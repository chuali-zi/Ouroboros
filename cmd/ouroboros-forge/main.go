// Command ouroboros-forge compiles OpenAPI 3.x, Swagger 2.0, HAR 1.2 captures,
// HTTP access logs, and plain HTTP route lists offline into OpSec-clean,
// scene.Compile-validated Ouroboros scenario.json profiles, diffs compiled
// scenarios offline, and generates deterministic multi-format canary decoy packs.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"strings"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/canary"
	"github.com/chuali-zi/Ouroboros/internal/forge"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const version = "v7.1.0"

const usage = `ouroboros-forge — Ouroboros v7.1.0 Offline API-to-Scenario Compiler & Canary Generator
  ouroboros-forge compile -input <file|-> [-format auto|openapi|swagger|har|accesslog|routes] [-domain ...] [-product ...] [-org ...] [-cookie-name ...] [-token-prefix ...] [-server-header ...] [-seed 0] [-deep-loop-depth 4] [-max-lures 32] [-enable-org-mesh] [-out scenario.json]
  ouroboros-forge inspect -input <file|-> [-format auto|openapi|swagger|har|accesslog|routes] [-json]
  ouroboros-forge diff -old <a.json> -new <b.json> [-json]
  ouroboros-forge canary [-scenario <file>] [-format all|env,kubeconfig,aws,docker,terraform,ssh_config,svg] [-out <dir|->] [-campaign canary-plant] [-base-url <url>] [-dns-zone <zone>] [-canary-key-file <file>] [-json]
  ouroboros-forge version
Use a subcommand with -h for detailed flags.
`

type inspectOutput struct {
	Format         string             `json:"format"`
	SpecVersion    string             `json:"spec_version,omitempty"`
	Title          string             `json:"title,omitempty"`
	APIVersion     string             `json:"api_version,omitempty"`
	Description    string             `json:"description,omitempty"`
	BasePath       string             `json:"base_path,omitempty"`
	Hosts          []string           `json:"hosts,omitempty"`
	AuthSchemes    []forge.AuthScheme `json:"auth_schemes,omitempty"`
	EndpointsCount int                `json:"endpoints_count"`
	Endpoints      []forge.Endpoint   `json:"endpoints"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, usage)
		return 0
	}

	cmd := args[0]
	switch cmd {
	case "version":
		return runVersion(args[1:], stdout, stderr)
	case "compile":
		return runCompile(args[1:], stdin, stdout, stderr)
	case "inspect":
		return runInspect(args[1:], stdin, stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "canary":
		return runCanary(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "ouroboros-forge: unknown command %q\n", cmd)
		return 2
	}
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "ouroboros-forge version: unexpected positional arguments")
		return 2
	}
	fmt.Fprintln(stdout, "ouroboros-forge", version, runtime.Version(), runtime.GOOS+"/"+runtime.GOARCH)
	return 0
}

func runCompile(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("compile", flag.ContinueOnError)
	fs.SetOutput(stderr)

	inputPath := fs.String("input", "", "path to OpenAPI 3.x, Swagger 2.0, HAR 1.2, access log, or route list (- for stdin)")
	format := fs.String("format", forge.FormatAuto, "input format: auto, openapi, swagger, har, accesslog, or routes")
	domain := fs.String("domain", "", "override scenario primary domain")
	product := fs.String("product", "", "override scenario product display name")
	org := fs.String("org", "", "override scenario organization name")
	cookieName := fs.String("cookie-name", "", "override session cookie name")
	tokenPrefix := fs.String("token-prefix", "", "override HoneyToken prefix (2..8 lowercase alnum)")
	serverHeader := fs.String("server-header", "", "override HTTP Server header")
	seed := fs.Uint64("seed", 0, "deterministic world seed (0 = derive from spec)")
	deepLoopDepth := fs.Int("deep-loop-depth", 4, "causal depth for deep loop trigger (2..64)")
	maxLures := fs.Int("max-lures", forge.MaxLuresCap, "maximum custom lures to emit (1..32)")
	enableOrgMesh := fs.Bool("enable-org-mesh", false, "enable multi-host OrgMesh topology synthesis")
	outPath := fs.String("out", "scenario.json", "output file path (- for raw JSON on stdout)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "ouroboros-forge compile: unexpected positional arguments")
		return 2
	}
	if strings.TrimSpace(*inputPath) == "" {
		fmt.Fprintln(stderr, "ouroboros-forge compile: -input is required")
		return 2
	}
	if strings.TrimSpace(*outPath) == "" {
		fmt.Fprintln(stderr, "ouroboros-forge compile: -out must not be empty")
		return 2
	}
	if *seed > math.MaxUint32 {
		fmt.Fprintf(stderr, "ouroboros-forge compile: -seed %d exceeds uint32 maximum\n", *seed)
		return 2
	}

	raw, err := readBoundedInput(*inputPath, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-forge compile: read input: %v\n", err)
		return 2
	}

	spec, err := forge.ParseFormat(raw, *format)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-forge compile: parse input: %v\n", err)
		return 2
	}

	res, err := forge.Compile(spec, forge.ForgeOptions{
		Domain:        *domain,
		Product:       *product,
		Org:           *org,
		CookieName:    *cookieName,
		TokenPrefix:   *tokenPrefix,
		ServerHeader:  *serverHeader,
		Seed:          uint32(*seed),
		DeepLoopDepth: *deepLoopDepth,
		EnableOrgMesh: *enableOrgMesh,
		MaxLures:      *maxLures,
	})
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-forge compile: %v\n", err)
		return 1
	}

	if *outPath == "-" {
		if _, err := stdout.Write(res.ScenarioJSON); err != nil {
			fmt.Fprintf(stderr, "ouroboros-forge compile: write stdout: %v\n", err)
			return 1
		}
		return 0
	}

	if err := writeNewFileExclusive(*outPath, res.ScenarioJSON); err != nil {
		fmt.Fprintf(stderr, "ouroboros-forge compile: write %s: %v\n", *outPath, err)
		return 1
	}

	fmt.Fprintf(stdout, "Forged %s (%s) -> %s · world=%s · domain=%s · services=%d · lures=%d · skipped=%d · bytes=%d\n",
		spec.Format, res.CompiledWorld.Product(), *outPath, res.CompiledWorld.ID(),
		res.CompiledWorld.Domain(), res.ServicesCount, res.LuresCount, len(res.SkippedRoutes), len(res.ScenarioJSON))
	return 0
}

func runInspect(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)

	inputPath := fs.String("input", "", "path to OpenAPI 3.x, Swagger 2.0, HAR 1.2, access log, or route list (- for stdin)")
	format := fs.String("format", forge.FormatAuto, "input format: auto, openapi, swagger, har, accesslog, or routes")
	asJSON := fs.Bool("json", false, "output parsed specification summary as JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "ouroboros-forge inspect: unexpected positional arguments")
		return 2
	}
	if strings.TrimSpace(*inputPath) == "" {
		fmt.Fprintln(stderr, "ouroboros-forge inspect: -input is required")
		return 2
	}

	raw, err := readBoundedInput(*inputPath, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-forge inspect: read input: %v\n", err)
		return 2
	}

	spec, err := forge.ParseFormat(raw, *format)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-forge inspect: parse input: %v\n", err)
		return 2
	}

	if *asJSON {
		rep := inspectOutput{
			Format:         spec.Format,
			SpecVersion:    spec.SpecVersion,
			Title:          spec.Title,
			APIVersion:     spec.APIVersion,
			Description:    spec.Description,
			BasePath:       spec.BasePath,
			Hosts:          spec.Hosts,
			AuthSchemes:    spec.AuthSchemes,
			EndpointsCount: len(spec.Endpoints),
			Endpoints:      spec.Endpoints,
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "ouroboros-forge inspect: encode JSON: %v\n", err)
			return 1
		}
		if _, err := stdout.Write(buf.Bytes()); err != nil {
			fmt.Fprintf(stderr, "ouroboros-forge inspect: write stdout: %v\n", err)
			return 1
		}
		return 0
	}

	writeInspectText(stdout, spec)
	return 0
}

func runDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)

	oldPath := fs.String("old", "", "path to baseline scenario.json file")
	newPath := fs.String("new", "", "path to updated scenario.json file")
	asJSON := fs.Bool("json", false, "output scenario diff report as JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "ouroboros-forge diff: unexpected positional arguments")
		return 2
	}
	if strings.TrimSpace(*oldPath) == "" || strings.TrimSpace(*newPath) == "" {
		fmt.Fprintln(stderr, "ouroboros-forge diff: -old and -new are required")
		return 2
	}

	rep, err := forge.DiffScenarioFiles(*oldPath, *newPath)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-forge diff: %v\n", err)
		return 2
	}

	if *asJSON {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "ouroboros-forge diff: encode JSON: %v\n", err)
			return 2
		}
		if _, err := stdout.Write(buf.Bytes()); err != nil {
			fmt.Fprintf(stderr, "ouroboros-forge diff: write stdout: %v\n", err)
			return 2
		}
	} else {
		if _, err := io.WriteString(stdout, rep.FormatText()); err != nil {
			fmt.Fprintf(stderr, "ouroboros-forge diff: write stdout: %v\n", err)
			return 2
		}
	}

	if rep.HasChanges {
		return 1
	}
	return 0
}

func runCanary(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("canary", flag.ContinueOnError)
	fs.SetOutput(stderr)

	scenarioPath := fs.String("scenario", "", "path to custom scenario JSON (empty uses built-in default, max 32 KiB)")
	formatSpec := fs.String("format", canary.FormatAll, "canary formats: all or comma-separated subset of env,kubeconfig,aws,docker,terraform,ssh_config,svg")
	outDir := fs.String("out", "-", "output directory for canary files and canary-manifest.json (- for stdout preview only)")
	campaign := fs.String("campaign", canary.DefaultCampaignLabel, "canary campaign deployment label")
	baseURL := fs.String("base-url", "", "optional HTTP/HTTPS callback base URL (defaults to https://<domain>)")
	dnsZone := fs.String("dns-zone", "", "optional OOB DNS telemetry zone (defaults to scenario domain)")
	canaryKeyFile := fs.String("canary-key-file", "", "optional path to owner-only (0600) 32..128B HMAC key file")
	asJSON := fs.Bool("json", false, "output canary manifest as JSON on stdout")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "ouroboros-forge canary: unexpected positional arguments")
		return 2
	}
	if strings.TrimSpace(*outDir) == "" {
		fmt.Fprintln(stderr, "ouroboros-forge canary: -out must not be empty")
		return 2
	}

	formats, err := canary.ParseFormats(*formatSpec)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-forge canary: invalid -format: %v\n", err)
		return 2
	}

	rawScenario := config.Default
	if trimmedScenario := strings.TrimSpace(*scenarioPath); trimmedScenario != "" {
		rawScenario, err = readRegularFileBounded(trimmedScenario, scene.MaxConfigBytes)
		if err != nil {
			fmt.Fprintf(stderr, "ouroboros-forge canary: read -scenario: %v\n", err)
			return 2
		}
	}
	world, err := scene.Compile(rawScenario)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-forge canary: compile scenario: %v\n", err)
		return 2
	}

	var explicitKey []byte
	if trimmedKey := strings.TrimSpace(*canaryKeyFile); trimmedKey != "" {
		explicitKey, err = canary.LoadCanaryKeyFile(trimmedKey)
		if err != nil {
			fmt.Fprintf(stderr, "ouroboros-forge canary: load -canary-key-file: %v\n", err)
			return 2
		}
		defer clear(explicitKey)
	}

	pack, err := canary.Generate(world, canary.Options{
		Formats:       formats,
		CampaignLabel: *campaign,
		BaseURL:       *baseURL,
		DNSZone:       *dnsZone,
		ExplicitKey:   explicitKey,
	})
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-forge canary: %v\n", err)
		return 2
	}

	if *outDir != "-" {
		if err := canary.WritePack(*outDir, pack); err != nil {
			fmt.Fprintf(stderr, "ouroboros-forge canary: write %s: %v\n", *outDir, err)
			return 1
		}
	}

	if *asJSON {
		if _, err := stdout.Write(pack.ManifestJSON); err != nil {
			fmt.Fprintf(stderr, "ouroboros-forge canary: write stdout: %v\n", err)
			return 1
		}
		return 0
	}

	if _, err := io.WriteString(stdout, pack.FormatText()); err != nil {
		fmt.Fprintf(stderr, "ouroboros-forge canary: write stdout: %v\n", err)
		return 1
	}
	if *outDir != "-" {
		fmt.Fprintf(stdout, "Written %d canary artifacts + %s -> %s\n", len(pack.Artifacts), canary.ManifestFile, *outDir)
	}
	return 0
}

func readRegularFileBounded(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("file must not be a symlink")
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("expected a regular file within %d bytes", limit)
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
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Size() > limit {
		return nil, errors.New("file changed while opening")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("file exceeds %d bytes", limit)
	}
	return b, nil
}

func writeInspectText(w io.Writer, spec *forge.Spec) {
	if spec.SpecVersion != "" {
		fmt.Fprintf(w, "Format: %s (%s)\n", spec.Format, spec.SpecVersion)
	} else {
		fmt.Fprintf(w, "Format: %s\n", spec.Format)
	}
	if spec.Title != "" {
		if spec.APIVersion != "" {
			fmt.Fprintf(w, "Title: %s (%s)\n", spec.Title, spec.APIVersion)
		} else {
			fmt.Fprintf(w, "Title: %s\n", spec.Title)
		}
	}
	if spec.BasePath != "" {
		fmt.Fprintf(w, "BasePath: %s\n", spec.BasePath)
	}
	if len(spec.Hosts) > 0 {
		fmt.Fprintf(w, "Hosts (%d): %s\n", len(spec.Hosts), strings.Join(spec.Hosts, ", "))
	}
	if len(spec.AuthSchemes) > 0 {
		parts := make([]string, 0, len(spec.AuthSchemes))
		for _, s := range spec.AuthSchemes {
			detail := s.Type
			if s.Scheme != "" {
				detail += "/" + s.Scheme
			} else if s.In != "" {
				detail += "/" + s.In
			}
			parts = append(parts, fmt.Sprintf("%s (%s)", s.Name, detail))
		}
		fmt.Fprintf(w, "AuthSchemes (%d): %s\n", len(spec.AuthSchemes), strings.Join(parts, ", "))
	}
	fmt.Fprintf(w, "Endpoints (%d):\n", len(spec.Endpoints))
	for _, ep := range spec.Endpoints {
		authMark := ""
		if ep.Auth {
			authMark = " [auth]"
		}
		fmt.Fprintf(w, "  %-7s %s%s\n", ep.Method, ep.Path, authMark)
	}
}

func readBoundedInput(path string, stdin io.Reader) ([]byte, error) {
	limit := int64(forge.MaxInputBytes)
	if path == "-" {
		if stdin == nil {
			return nil, errors.New("stdin is unavailable")
		}
		b, err := io.ReadAll(io.LimitReader(stdin, limit+1))
		if err != nil {
			return nil, err
		}
		if int64(len(b)) > limit {
			return nil, fmt.Errorf("stdin exceeds %d bytes", limit)
		}
		return b, nil
	}

	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("expected a regular file within 4 MiB limit")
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
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Size() > limit {
		return nil, errors.New("input file changed while opening")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("file exceeds %d bytes", limit)
	}
	return b, nil
}

func writeNewFileExclusive(dest string, data []byte) error {
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(dest)
		return err
	}
	if err = f.Close(); err != nil {
		_ = os.Remove(dest)
		return err
	}
	return nil
}
