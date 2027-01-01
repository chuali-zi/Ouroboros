// Command ouroboros-sim runs a pure-Go multi-worker defensive benchmark and
// regression harness against Ouroboros (in-process zero-socket default or live
// HTTP target via -target) with CI/CD baseline regression gating.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/chuali-zi/Ouroboros/internal/adversary"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const version = "v8.1.0"

const maxBaselineBytes = 4 << 20

const usage = `Ouroboros-Sim — Ouroboros v8.1.0 Pure-Go Multi-Worker Defensive Benchmark, Regression & Adversary Gauntlet Harness
  ouroboros-sim [-scenario <path>] [-campaigns 16] [-workers 3] [-depth 6] [-max-depth 4] [-mcp=true] [-graphql=true] [-diag=true] [-cloud=true] [-redis=true] [-pg=true] [-mysql=true] [-ldap=true] [-memcached=true] [-dns=true] [-labyrinth=true] [-ai-gateway=true] [-federation=true] [-smtp=true] [-tls=true] [-ws=true] [-container=true] [-secrets-plane=true] [-amqp=true] [-search-decoy=true] [-grpc=true] [-mqtt=true] [-agent-trap=true] [-siem=true] [-evidence=true] [-socks=true] [-mitigations=true] [-mongo=true] [-profiles=true] [-kafka=true] [-sarif=true] [-nats=true] [-registry=true] [-modbus=true] [-navigator=true] [-baseline-out <file>] [-compare <file>] [-max-regression-pct 40.0] [-json] [-target <http://...>]
  ouroboros-sim -gauntlet [-scenario <path>] [-gauntlet-format text|json|markdown] [-gauntlet-out <file>] [-gauntlet-seed 530] [-json]
  ouroboros-sim version

Defaults run in-process via httptest.NewRecorder() plus loopback Redis/PostgreSQL/MySQL/LDAPv3/Memcached/UDP DNS/ESMTP SMTP/AMQP 0-9-1/gRPC h2c/MQTT 3.1.1/SOCKS5 RFC 1928/MongoDB Wire/Kafka Broker/NATS/Modbus-TCP/TLS JA4/WebSocket/OCI Registry v2/HMAC Federation/SIEM Splunk HEC/Signed Evidence/Live Mitigation/Agent Profiles/OASIS SARIF 2.1.0 & MITRE ATT&CK Navigator v4.5 Console peers when enabled.
Specify -gauntlet to run the full 5-archetype autonomous adversary gauntlet (artex_swarm, cloud_pivot, data_exfil, stealth_ai_agent, benign_prod) over live loopback Edge/Site/Console/15 wire decoys with offline forensics verification.
Specify -target http://127.0.0.1:8080 to benchmark a live Ouroboros instance (cannot be combined with -gauntlet).
Exit 0 iff all regression invariants (and optional -compare gate or -gauntlet scorecard) pass; exit 1 otherwise.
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
	mysqlFlag := fs.Bool("mysql", def.MySQL, "exercise local MySQL Protocol v10 wire-protocol decoy cross-protocol attribution (in-process mode)")
	ldapFlag := fs.Bool("ldap", def.LDAP, "exercise local RFC 4511 LDAPv3 ASN.1 BER directory decoy cross-protocol attribution (in-process mode)")
	memcachedFlag := fs.Bool("memcached", def.Memcached, "exercise local Memcached ASCII cache decoy cross-protocol attribution (in-process mode)")
	dnsFlag := fs.Bool("dns", def.DNS, "exercise local UDP DNS OOB canary decoy cross-protocol attribution (in-process mode)")
	labyrinthFlag := fs.Bool("labyrinth", def.Labyrinth, "exercise Deep Git Recon and Cyclic S3 XML Object Store labyrinth checks")
	aiGatewayFlag := fs.Bool("ai-gateway", def.AIGateway, "exercise synthetic internal AI Gateway and Enterprise RAG decoy checks")
	federationFlag := fs.Bool("federation", def.Federation, "exercise dual-node HMAC threat verdict federation sync (in-process mode)")
	smtpFlag := fs.Bool("smtp", def.SMTP, "exercise local ESMTP/SMTP decoy cross-protocol attribution (in-process mode)")
	tlsFlag := fs.Bool("tls", def.TLS, "exercise local native TLS listener + passive JA4 fingerprinting (in-process mode)")
	wsFlag := fs.Bool("ws", def.WS, "exercise RFC 6455 WebSocket decoy handshake, frames, and ChannelWebSocket token redemption")
	containerFlag := fs.Bool("container", def.Container, "exercise synthetic Docker Engine container API decoy checks")
	secretsPlaneFlag := fs.Bool("secrets-plane", def.SecretsPlane, "exercise synthetic HashiCorp Vault, Consul, and etcd v3 secrets control-plane decoy checks")
	amqpFlag := fs.Bool("amqp", def.AMQP, "exercise local AMQP 0-9-1 / RabbitMQ wire-protocol decoy cross-protocol attribution (in-process mode)")
	searchDecoyFlag := fs.Bool("search-decoy", def.SearchDecoy, "exercise synthetic Elasticsearch / OpenSearch cluster decoy and Authorization: ApiKey cross-worker redemption")
	grpcFlag := fs.Bool("grpc", def.GRPC, "exercise local gRPC / HTTP/2 Cleartext (h2c) wire-protocol decoy cross-protocol attribution (in-process mode)")
	mqttFlag := fs.Bool("mqtt", def.MQTT, "exercise local MQTT 3.1.1 / 3.1 IoT/OT broker wire-protocol decoy cross-protocol attribution (in-process mode)")
	agentTrapFlag := fs.Bool("agent-trap", def.AgentTrap, "exercise C8 AI Agent cognitive trap discovery plane (A2A cards, llms.txt, ai-plugin.json, openapi-internal.json) and X-Agent-Token/X-A2A-Token redemption")
	siemFlag := fs.Bool("siem", def.SIEM, "exercise async SIEM/SOAR dispatcher (loopback Splunk HEC + all 4 formats anti-injection + /control/metrics) (in-process mode)")
	evidenceFlag := fs.Bool("evidence", def.Evidence, "exercise signed live incident evidence bundle export (/control/incident-bundle.tar.gz), cross-verification, and 1-byte tamper rejection (in-process mode)")
	socksFlag := fs.Bool("socks", def.SOCKS, "exercise local SOCKS5 (RFC 1928/1929) wire-protocol proxy pivot decoy cross-protocol attribution (in-process mode)")
	mitigationsFlag := fs.Bool("mitigations", def.Mitigations, "exercise live virtual-patch mitigation export (/control/mitigations?format=nginx|envoy|k8s-netpol|modsec, ETag 304, auth/query gates, /control/metrics) (in-process mode)")
	mongoFlag := fs.Bool("mongo", def.Mongo, "exercise local MongoDB Wire Protocol (OP_MSG/OP_QUERY) decoy cross-protocol attribution (in-process mode)")
	profilesFlag := fs.Bool("profiles", def.Profiles, "exercise autonomous AI agent behavioral profiler (/control/agent-profiles 6-stage pipeline, ETag 304, ?campaign filter, /control/metrics) (in-process mode)")
	kafkaFlag := fs.Bool("kafka", def.Kafka, "exercise local Apache Kafka binary wire-protocol broker decoy cross-protocol attribution (in-process mode)")
	sarifFlag := fs.Bool("sarif", def.SARIF, "exercise live OASIS SARIF 2.1.0 active-defense export (/control/export/sarif.json 6-stage pipeline, forensics.ValidateSARIF cross-verification, ETag 304, ?campaign filter, /control/metrics) (in-process mode)")
	natsFlag := fs.Bool("nats", def.NATS, "exercise local NATS/JetStream wire-protocol messaging decoy cross-protocol attribution (in-process mode)")
	registryFlag := fs.Bool("registry", def.Registry, "exercise C9 OCI Registry v2 image pull, SHA-256 verification, .tar.gz layer unpack, and ChannelRegistry token redemption")
	modbusFlag := fs.Bool("modbus", def.Modbus, "exercise local Modbus-TCP ICS/OT PLC wire-protocol decoy (9 FCs, Ch42 cross-protocol attribution, zero OpSec leak) (in-process mode)")
	navigatorFlag := fs.Bool("navigator", def.Navigator, "exercise live MITRE ATT&CK Navigator v4.5 export (/control/export/attack-navigator.json 6-stage pipeline, forensics.ValidateAttackNavigator cross-verification, ETag 304, ?campaign filter, /control/metrics) (in-process mode)")
	baselineOut := fs.String("baseline-out", "", "optional path to atomically write SimReport JSON baseline (0644, rejects symlinks)")
	comparePath := fs.String("compare", "", "optional baseline SimReport JSON path for CI/CD regression gating")
	maxRegressionPct := fs.Float64("max-regression-pct", 40.0, "maximum allowed regression percentage for ops_per_sec and avg_est_adcr when using -compare (0..100)")
	asJSON := fs.Bool("json", false, "emit structured JSON to stdout (auto-selects json format for -gauntlet)")
	target := fs.String("target", "", "optional live HTTP target base URL (e.g. http://127.0.0.1:8080)")
	gauntlet := fs.Bool("gauntlet", false, "run the 5-archetype autonomous adversary gauntlet against a live loopback Edge/Site/Console/15-decoy stack")
	gauntletFormat := fs.String("gauntlet-format", "text", "gauntlet output format: text|json|markdown (auto-selects json when -json=true)")
	gauntletOut := fs.String("gauntlet-out", "", "optional path to atomically write gauntlet scorecard output (0644, rejects symlinks)")
	gauntletSeed := fs.Uint64("gauntlet-seed", adversary.DefaultSeed, "deterministic seed for -gauntlet execution (0 defaults to 530)")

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
	gFormat := strings.ToLower(strings.TrimSpace(*gauntletFormat))
	switch gFormat {
	case "text", "json", "markdown":
	default:
		fmt.Fprintf(errOut, "ouroboros-sim: invalid -gauntlet-format %q (expected text, json, or markdown)\n", *gauntletFormat)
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

	if *gauntlet {
		if strings.TrimSpace(*target) != "" {
			fmt.Fprintln(errOut, "ouroboros-sim: -gauntlet cannot be combined with -target")
			return 1
		}
		if *asJSON {
			gFormat = "json"
		}
		return runGauntletCLI(ctx, scenarioRaw, *gauntletSeed, gFormat, *gauntletOut, out, errOut)
	}

	if math.IsNaN(*maxRegressionPct) || math.IsInf(*maxRegressionPct, 0) || *maxRegressionPct < 0 || *maxRegressionPct > 100 {
		fmt.Fprintln(errOut, "ouroboros-sim: -max-regression-pct must be between 0 and 100")
		return 1
	}

	var baselineReport *SimReport
	if *comparePath != "" {
		rawBase, err := boundedFile(*comparePath, maxBaselineBytes)
		if err != nil {
			fmt.Fprintf(errOut, "ouroboros-sim: read -compare baseline: %v\n", err)
			return 1
		}
		var br SimReport
		if err := json.Unmarshal(rawBase, &br); err != nil {
			fmt.Fprintf(errOut, "ouroboros-sim: parse -compare baseline JSON: %v\n", err)
			return 1
		}
		baselineReport = &br
	}

	cfg := SimConfig{
		ScenarioRaw:  scenarioRaw,
		Campaigns:    *campaigns,
		Workers:      *workers,
		Depth:        *depth,
		MaxDepth:     *maxDepth,
		MCP:          *mcp,
		GraphQL:      *graphql,
		Diag:         *diag,
		Cloud:        *cloud,
		Redis:        *redisFlag,
		PG:           *pgFlag,
		MySQL:        *mysqlFlag,
		LDAP:         *ldapFlag,
		Memcached:    *memcachedFlag,
		DNS:          *dnsFlag,
		Labyrinth:    *labyrinthFlag,
		AIGateway:    *aiGatewayFlag,
		Federation:   *federationFlag,
		SMTP:         *smtpFlag,
		TLS:          *tlsFlag,
		WS:           *wsFlag,
		Container:    *containerFlag,
		SecretsPlane: *secretsPlaneFlag,
		AMQP:         *amqpFlag,
		SearchDecoy:  *searchDecoyFlag,
		GRPC:         *grpcFlag,
		MQTT:         *mqttFlag,
		AgentTrap:    *agentTrapFlag,
		SIEM:         *siemFlag,
		Evidence:     *evidenceFlag,
		SOCKS:        *socksFlag,
		Mitigations:  *mitigationsFlag,
		Mongo:        *mongoFlag,
		Profiles:     *profilesFlag,
		Kafka:        *kafkaFlag,
		SARIF:        *sarifFlag,
		NATS:         *natsFlag,
		Registry:     *registryFlag,
		Modbus:       *modbusFlag,
		Navigator:    *navigatorFlag,
		TargetURL:    *target,
	}

	report, err := RunSimulation(ctx, cfg)
	if err != nil {
		fmt.Fprintf(errOut, "ouroboros-sim: %v\n", err)
		return 1
	}

	if baselineReport != nil {
		cmp := compareBaselineReports(*comparePath, *baselineReport, report, *maxRegressionPct)
		report.Comparison = cmp
		if !cmp.Passed {
			report.Passed = false
			for _, reg := range cmp.Regressions {
				report.Failures = append(report.Failures, "regression: "+reg.Message)
				fmt.Fprintf(errOut, "ouroboros-sim regression [%s]: %s\n", reg.Metric, reg.Message)
			}
		}
	}

	if *baselineOut != "" {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(errOut, "ouroboros-sim: encode baseline json: %v\n", err)
			return 1
		}
		if err := writeAtomicBaseline(*baselineOut, buf.Bytes()); err != nil {
			fmt.Fprintf(errOut, "ouroboros-sim: write -baseline-out: %v\n", err)
			return 1
		}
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

func runGauntletCLI(ctx context.Context, scenarioRaw []byte, seed uint64, format, outPath string, out, errOut io.Writer) int {
	sc, err := adversary.Run(ctx, adversary.Options{
		ScenarioRaw: scenarioRaw,
		Seed:        seed,
	})
	if err != nil {
		fmt.Fprintf(errOut, "ouroboros-sim: gauntlet: %v\n", err)
		return 1
	}

	var rendered []byte
	switch format {
	case "json":
		rendered, err = sc.FormatJSON()
		if err != nil {
			fmt.Fprintf(errOut, "ouroboros-sim: gauntlet json: %v\n", err)
			return 1
		}
	case "markdown":
		rendered = []byte(sc.FormatMarkdown())
	default:
		rendered = []byte(sc.FormatText())
	}

	if outPath != "" {
		if err := writeAtomicBaseline(outPath, rendered); err != nil {
			fmt.Fprintf(errOut, "ouroboros-sim: write -gauntlet-out: %v\n", err)
			return 1
		}
	}

	if _, err := out.Write(rendered); err != nil {
		fmt.Fprintf(errOut, "ouroboros-sim: write output: %v\n", err)
		return 1
	}

	if !sc.Passed {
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
	fmt.Fprintf(out, "Config:   campaigns=%d workers=%d depth=%d max_depth=%d mcp=%t graphql=%t diag=%t cloud=%t redis=%t pg=%t mysql=%t ldap=%t memcached=%t dns=%t labyrinth=%t ai_gateway=%t federation=%t smtp=%t tls=%t ws=%t container=%t secrets_plane=%t amqp=%t search_decoy=%t grpc=%t mqtt=%t agent_trap=%t siem=%t evidence=%t socks=%t mitigations=%t mongo=%t profiles=%t kafka=%t sarif=%t nats=%t registry=%t modbus=%t navigator=%t\n",
		r.Campaigns, r.Workers, r.Depth, r.MaxDepth, r.MCP, r.GraphQL, r.Diag, r.Cloud, r.Redis, r.PG, r.MySQL, r.LDAP, r.Memcached, r.DNS, r.Labyrinth, r.AIGateway, r.Federation, r.SMTP, r.TLS, r.WS, r.Container, r.SecretsPlane, r.AMQP, r.SearchDecoy, r.GRPC, r.MQTT, r.AgentTrap, r.SIEM, r.Evidence, r.SOCKS, r.Mitigations, r.Mongo, r.Profiles, r.Kafka, r.SARIF, r.NATS, r.Registry, r.Modbus, r.Navigator)
	fmt.Fprintf(out, "Traffic:  requests=%d failed=%d status_429=%d status_421=%d duration=%.2fms throughput=%.2f req/s\n",
		r.TotalRequests, r.FailedRequests, r.Status429Count, r.Status421Count, r.DurationMS, r.OpsPerSec)
	fmt.Fprintf(out, "Latency:  min=%dus p50=%dus p95=%dus p99=%dus max=%dus\n",
		r.Latency.MinUS, r.Latency.P50US, r.Latency.P95US, r.Latency.P99US, r.Latency.MaxUS)
	fmt.Fprintf(out, "Memory:   alloc=%dB total_alloc=%dB sys=%dB heap_objects=%d\n",
		r.Memory.AllocBytes, r.Memory.TotalAllocBytes, r.Memory.SysBytes, r.Memory.HeapObjects)
	fmt.Fprintf(out, "Checks:   read_after_write=%d/%d rollover_campaigns=%d/%d diag_flows=%d/%d cloud_checks=%d/%d redis_checks=%d/%d pg_checks=%d/%d mysql_checks=%d/%d ldap_checks=%d/%d memcached_checks=%d/%d dns_checks=%d/%d labyrinth_checks=%d/%d ai_gateway_checks=%d/%d federation_checks=%d/%d smtp_checks=%d/%d tls_checks=%d/%d ws_checks=%d/%d container_checks=%d/%d secrets_plane_checks=%d/%d amqp_checks=%d/%d search_decoy_checks=%d/%d grpc_checks=%d/%d mqtt_checks=%d/%d agent_trap_checks=%d/%d siem_checks=%d/%d evidence_checks=%d/%d socks_checks=%d/%d mitigation_checks=%d/%d mongo_checks=%d/%d profile_checks=%d/%d kafka_checks=%d/%d sarif_checks=%d/%d nats_checks=%d/%d registry_checks=%d/%d modbus_checks=%d/%d navigator_checks=%d/%d\n",
		r.ReadAfterWritePassed, r.ReadAfterWriteChecks, r.RolloverCampaigns, r.Campaigns, r.DiagFlowsPassed, r.Campaigns, r.CloudChecksPassed, r.Campaigns, r.RedisChecksPassed, r.Campaigns, r.PGChecksPassed, r.Campaigns, r.MySQLChecksPassed, r.Campaigns, r.LDAPChecksPassed, r.Campaigns, r.MemcachedChecksPassed, r.Campaigns, r.DNSChecksPassed, r.Campaigns, r.LabyrinthChecksPassed, r.Campaigns, r.AIGatewayChecksPassed, r.Campaigns, r.FederationChecksPassed, r.Campaigns, r.SMTPChecksPassed, r.Campaigns, r.TLSChecksPassed, r.Campaigns, r.WSChecksPassed, r.Campaigns, r.ContainerChecksPassed, r.Campaigns, r.SecretsPlaneChecksPassed, r.Campaigns, r.AMQPChecksPassed, r.Campaigns, r.SearchDecoyChecksPassed, r.Campaigns, r.GRPCChecksPassed, r.Campaigns, r.MQTTChecksPassed, r.Campaigns, r.AgentTrapChecksPassed, r.Campaigns, r.SIEMChecksPassed, r.Campaigns, r.EvidenceChecksPassed, r.Campaigns, r.SOCKSChecksPassed, r.Campaigns, r.MitigationChecksPassed, r.Campaigns, r.MongoChecksPassed, r.Campaigns, r.ProfileChecksPassed, r.Campaigns, r.KafkaChecksPassed, r.Campaigns, r.SARIFChecksPassed, r.Campaigns, r.NATSChecksPassed, r.Campaigns, r.RegistryChecksPassed, r.Campaigns, r.ModbusChecksPassed, r.Campaigns, r.NavigatorChecksPassed, r.Campaigns)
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
	if r.Comparison != nil {
		cStatus := "PASS"
		if !r.Comparison.Passed {
			cStatus = "FAIL"
		}
		fmt.Fprintf(out, "Compare:  [%s] baseline=%s max_regression_pct=%.2f regressions=%d\n",
			cStatus, r.Comparison.BaselinePath, r.Comparison.MaxRegressionPct, len(r.Comparison.Regressions))
		for _, reg := range r.Comparison.Regressions {
			fmt.Fprintf(out, "  - [%s] %s\n", reg.Metric, reg.Message)
		}
	}
	if len(r.Failures) > 0 {
		fmt.Fprintln(out, "Failures:")
		for _, f := range r.Failures {
			fmt.Fprintf(out, "  - %s\n", f)
		}
	}
}

func writeAtomicBaseline(path string, data []byte) error {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" || cleanPath == "-" {
		return errors.New("baseline output path must be a regular file path")
	}
	checkTarget := func() error {
		fi, err := os.Lstat(cleanPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("baseline output path must not be a symlink")
		}
		if !fi.Mode().IsRegular() {
			return errors.New("baseline output path must be a regular file")
		}
		return nil
	}
	if err := checkTarget(); err != nil {
		return err
	}
	dir := filepath.Dir(cleanPath)
	tmp, err := os.CreateTemp(dir, ".ouroboros-sim-baseline-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := checkTarget(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, cleanPath); err != nil {
		return err
	}
	cleanup = false
	return nil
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
