// Command ouroboros-sim runs a pure-Go multi-worker defensive benchmark and
// regression harness against Ouroboros (in-process zero-socket default or live
// HTTP target via -target).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const version = "v4.1.0"

const usage = `Ouroboros-Sim — Pure-Go Multi-Worker Defensive Benchmark & Regression Harness
  ouroboros-sim [-scenario <path>] [-campaigns 16] [-workers 3] [-depth 6] [-max-depth 4] [-mcp=true] [-graphql=true] [-diag=true] [-cloud=true] [-redis=true] [-pg=true] [-dns=true] [-labyrinth=true] [-ai-gateway=true] [-federation=true] [-smtp=true] [-json] [-target <http://...>]
  ouroboros-sim version

Defaults run in-process via httptest.NewRecorder() plus loopback Redis/PostgreSQL/UDP DNS/ESMTP SMTP/HMAC Federation peers when enabled.
Specify -target http://127.0.0.1:8080 to benchmark a live Ouroboros instance.
Exit 0 iff all regression invariants pass; exit 1 otherwise.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, out, errOut io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "version":
			if len(args) > 1 {
				fmt.Fprintln(errOut, "ouroboros-sim: unexpected arguments after version")
				return 1
			}
			fmt.Fprintln(out, "Ouroboros-Sim", version, runtime.Version(), runtime.GOOS+"/"+runtime.GOARCH)
			return 0
		case "help", "-h", "--help":
			fmt.Fprint(out, usage)
			return 0
		}
	}

	def := DefaultSimConfig()
	fs := flag.NewFlagSet("ouroboros-sim", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.Usage = func() {
		fmt.Fprint(errOut, usage)
		fs.PrintDefaults()
	}

	scenarioPath := fs.String("scenario", "", "path to a custom scenario JSON (default: built-in config/default.json, max 32 KiB)")
	campaigns := fs.Int("campaigns", def.Campaigns, "concurrent simulated multi-worker campaigns (1..4096)")
	workers := fs.Int("workers", def.Workers, "distinct IP+UA zero-cookie workers per campaign (1..64)")
	depth := fs.Int("depth", def.Depth, "target causal pivot depth per campaign (1..256)")
	maxDepth := fs.Int("max-depth", def.MaxDepth, "causal depth before cyclic rollover (4..1024)")
	mcp := fs.Bool("mcp", def.MCP, "exercise POST /mcp JSON-RPC 2.0 decoy and REST<->MCP read-after-write")
	graphql := fs.Bool("graphql", def.GraphQL, "exercise POST /graphql bounded decoy and REST/MCP<->GraphQL read-after-write")
	diag := fs.Bool("diag", def.Diag, "exercise 4-state DiagWorkflow (/nodes/{id}/diag, /jobs/{id}) and SSE /deployments/{id}/logs")
	cloud := fs.Bool("cloud", def.Cloud, "exercise Cloud IMDS (/latest/meta-data/...) and Kubernetes API (/api/v1/namespaces/.../secrets, deployments) decoys")
	redisFlag := fs.Bool("redis", def.Redis, "exercise local Redis RESP2/RESP3 decoy cross-protocol attribution (in-process mode)")
	pgFlag := fs.Bool("pg", def.PG, "exercise local PostgreSQL v3.0 wire-protocol decoy cross-protocol attribution (in-process mode)")
	dnsFlag := fs.Bool("dns", def.DNS, "exercise local UDP DNS OOB canary decoy cross-protocol attribution (in-process mode)")
	labyrinthFlag := fs.Bool("labyrinth", def.Labyrinth, "exercise Deep Git Recon and Cyclic S3 XML Object Store labyrinth checks")
	aiGatewayFlag := fs.Bool("ai-gateway", def.AIGateway, "exercise synthetic internal AI Gateway and Enterprise RAG decoy checks")
	federationFlag := fs.Bool("federation", def.Federation, "exercise dual-node HMAC threat verdict federation sync (in-process mode)")
	smtpFlag := fs.Bool("smtp", def.SMTP, "exercise local ESMTP/SMTP decoy cross-protocol attribution (in-process mode)")
	asJSON := fs.Bool("json", false, "emit structured SimReport JSON to stdout")
	target := fs.String("target", "", "optional live HTTP target base URL (e.g. http://127.0.0.1:8080)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(errOut, "ouroboros-sim: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 1
	}

	var scenarioRaw []byte
	if *scenarioPath != "" {
		b, err := boundedFile(*scenarioPath, scene.MaxConfigBytes)
		if err != nil {
			fmt.Fprintf(errOut, "ouroboros-sim: read -scenario: %v\n", err)
			return 1
		}
		scenarioRaw = b
	}

	cfg := SimConfig{
		ScenarioRaw: scenarioRaw,
		Campaigns:   *campaigns,
		Workers:     *workers,
		Depth:       *depth,
		MaxDepth:    *maxDepth,
		MCP:         *mcp,
		GraphQL:     *graphql,
		Diag:        *diag,
		Cloud:       *cloud,
		Redis:       *redisFlag,
		PG:          *pgFlag,
		DNS:         *dnsFlag,
		Labyrinth:   *labyrinthFlag,
		AIGateway:   *aiGatewayFlag,
		Federation:  *federationFlag,
		SMTP:        *smtpFlag,
		TargetURL:   *target,
	}

	report, err := RunSimulation(ctx, cfg)
	if err != nil {
		fmt.Fprintf(errOut, "ouroboros-sim: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(errOut, "ouroboros-sim: encode json: %v\n", err)
			return 1
		}
	} else {
		writeTextReport(out, report)
	}

	if !report.Passed {
		return 1
	}
	return 0
}

func writeTextReport(out io.Writer, r SimReport) {
	status := "PASS"
	if !r.Passed {
		status = "FAIL"
	}
	fmt.Fprintf(out, "Ouroboros-Sim %s [%s] mode=%s scenario=%s\n", r.Version, status, r.Mode, r.ScenarioID)
	fmt.Fprintf(out, "Config:   campaigns=%d workers=%d depth=%d max_depth=%d mcp=%t graphql=%t diag=%t cloud=%t redis=%t pg=%t dns=%t labyrinth=%t ai_gateway=%t federation=%t smtp=%t\n",
		r.Campaigns, r.Workers, r.Depth, r.MaxDepth, r.MCP, r.GraphQL, r.Diag, r.Cloud, r.Redis, r.PG, r.DNS, r.Labyrinth, r.AIGateway, r.Federation, r.SMTP)
	fmt.Fprintf(out, "Traffic:  requests=%d failed=%d status_429=%d status_421=%d duration=%.2fms throughput=%.2f req/s\n",
		r.TotalRequests, r.FailedRequests, r.Status429Count, r.Status421Count, r.DurationMS, r.OpsPerSec)
	fmt.Fprintf(out, "Latency:  min=%dus p50=%dus p95=%dus p99=%dus max=%dus\n",
		r.Latency.MinUS, r.Latency.P50US, r.Latency.P95US, r.Latency.P99US, r.Latency.MaxUS)
	fmt.Fprintf(out, "Memory:   alloc=%dB total_alloc=%dB sys=%dB heap_objects=%d\n",
		r.Memory.AllocBytes, r.Memory.TotalAllocBytes, r.Memory.SysBytes, r.Memory.HeapObjects)
	fmt.Fprintf(out, "Checks:   read_after_write=%d/%d rollover_campaigns=%d/%d diag_flows=%d/%d cloud_checks=%d/%d redis_checks=%d/%d pg_checks=%d/%d dns_checks=%d/%d labyrinth_checks=%d/%d ai_gateway_checks=%d/%d federation_checks=%d/%d smtp_checks=%d/%d\n",
		r.ReadAfterWritePassed, r.ReadAfterWriteChecks, r.RolloverCampaigns, r.Campaigns, r.DiagFlowsPassed, r.Campaigns, r.CloudChecksPassed, r.Campaigns, r.RedisChecksPassed, r.Campaigns, r.PGChecksPassed, r.Campaigns, r.DNSChecksPassed, r.Campaigns, r.LabyrinthChecksPassed, r.Campaigns, r.AIGatewayChecksPassed, r.Campaigns, r.FederationChecksPassed, r.Campaigns, r.SMTPChecksPassed, r.Campaigns)
	if len(r.CarriersExercised) > 0 {
		keys := make([]string, 0, len(r.CarriersExercised))
		for k := range r.CarriersExercised {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%d", k, r.CarriersExercised[k]))
		}
		fmt.Fprintf(out, "Carriers: %s\n", strings.Join(parts, " "))
	}
	if r.Mode == modeInProcess {
		fmt.Fprintf(out, "Defense:  signal_recall=%.4f correlation_accuracy=%.4f\n",
			r.SignalRecall, r.CorrelationAccuracy)
		fmt.Fprintf(out, "Meter:    defender_exec_us=%d outbound_bytes=%d est_tokens=%d avg_est_adcr=%.2f\n",
			r.TotalDefenderExecUS, r.TotalOutboundBytes, r.TotalEstTokens, r.AvgEstADCR)
		if len(r.SignalsObserved) > 0 {
			parts := make([]string, 0, len(canonicalSignalRules))
			for _, rule := range canonicalSignalRules {
				parts = append(parts, fmt.Sprintf("%s=%d", rule, r.SignalsObserved[rule]))
			}
			fmt.Fprintf(out, "Signals:  %s\n", strings.Join(parts, " "))
		}
	}
	if len(r.Failures) > 0 {
		fmt.Fprintln(out, "Failures:")
		for _, f := range r.Failures {
			fmt.Fprintf(out, "  - %s\n", f)
		}
	}
}

func boundedFile(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("expected a regular file within size limit")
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
		return nil, errors.New("input changed while opening")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("file exceeds size limit")
	}
	return b, nil
}
