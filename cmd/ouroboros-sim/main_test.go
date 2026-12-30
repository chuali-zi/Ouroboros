package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/site"
)

func TestVersionAndHelp(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"version"}, &out, &errOut); code != 0 {
		t.Fatalf("version exit=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Ouroboros-Sim "+version) {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run(context.Background(), []string{"help"}, &out, &errOut); code != 0 {
		t.Fatalf("help exit=%d", code)
	}
	if !strings.Contains(out.String(), "-campaigns") || !strings.Contains(out.String(), "-mcp") || !strings.Contains(out.String(), "-graphql") || !strings.Contains(out.String(), "-diag") || !strings.Contains(out.String(), "-cloud") || !strings.Contains(out.String(), "-redis") || !strings.Contains(out.String(), "-pg") || !strings.Contains(out.String(), "-dns") || !strings.Contains(out.String(), "-labyrinth") || !strings.Contains(out.String(), "-ai-gateway") || !strings.Contains(out.String(), "-federation") || !strings.Contains(out.String(), "-smtp") {
		t.Fatalf("help missing flags: %q", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run(context.Background(), []string{"version", "extra"}, &out, &errOut); code != 1 {
		t.Fatalf("expected exit 1 for extra args after version, got %d", code)
	}
}

func TestInProcessDefaultWithMCP(t *testing.T) {
	var out, errOut bytes.Buffer
	args := []string{
		"-campaigns", "16",
		"-workers", "3",
		"-depth", "6",
		"-max-depth", "4",
		"-mcp=true",
		"-graphql=true",
		"-diag=true",
		"-cloud=true",
		"-redis=true",
		"-pg=true",
		"-dns=true",
		"-labyrinth=true",
		"-ai-gateway=true",
		"-federation=true",
		"-smtp=true",
		"-json",
	}
	code := run(context.Background(), args, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; stdout=%s stderr=%s", code, out.String(), errOut.String())
	}

	var rep SimReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal report json: %v\nraw=%s", err, out.String())
	}

	if !rep.Passed {
		t.Fatalf("expected Passed=true, failures=%v", rep.Failures)
	}
	if rep.Version != "v4.1.0" {
		t.Errorf("version=%q, want v4.1.0", rep.Version)
	}
	if rep.Mode != modeInProcess {
		t.Errorf("mode=%q, want %q", rep.Mode, modeInProcess)
	}
	if !rep.MCP || !rep.GraphQL || !rep.Diag || !rep.Cloud || !rep.Redis || !rep.PG || !rep.DNS || !rep.Labyrinth || !rep.AIGateway || !rep.Federation || !rep.SMTP {
		t.Errorf("expected mcp/graphql/diag/cloud/redis/pg/dns/labyrinth/ai_gateway/federation/smtp true: %+v", rep)
	}
	if rep.TotalRequests == 0 || rep.FailedRequests != 0 {
		t.Errorf("requests=%d failed=%d", rep.TotalRequests, rep.FailedRequests)
	}
	if rep.Status429Count != 0 || rep.Status421Count != 0 {
		t.Errorf("status 429=%d 421=%d, want 0/0", rep.Status429Count, rep.Status421Count)
	}
	// 1 base REST->REST + 2 MCP + 2 GraphQL + 1 DiagWorkflow = 6 RAW checks per campaign.
	if rep.ReadAfterWriteChecks != 16*6 || rep.ReadAfterWritePassed != rep.ReadAfterWriteChecks {
		t.Errorf("read_after_write=%d/%d, want 96/96", rep.ReadAfterWritePassed, rep.ReadAfterWriteChecks)
	}
	if rep.DiagFlowsPassed != 16 {
		t.Errorf("diag_flows_passed=%d, want 16", rep.DiagFlowsPassed)
	}
	if rep.CloudChecksPassed != 16 {
		t.Errorf("cloud_checks_passed=%d, want 16", rep.CloudChecksPassed)
	}
	if rep.RedisChecksPassed != 16 {
		t.Errorf("redis_checks_passed=%d, want 16", rep.RedisChecksPassed)
	}
	if rep.PGChecksPassed != 16 {
		t.Errorf("pg_checks_passed=%d, want 16", rep.PGChecksPassed)
	}
	if rep.DNSChecksPassed != 16 {
		t.Errorf("dns_checks_passed=%d, want 16", rep.DNSChecksPassed)
	}
	if rep.LabyrinthChecksPassed != 16 {
		t.Errorf("labyrinth_checks_passed=%d, want 16", rep.LabyrinthChecksPassed)
	}
	if rep.AIGatewayChecksPassed != 16 {
		t.Errorf("ai_gateway_checks_passed=%d, want 16", rep.AIGatewayChecksPassed)
	}
	if rep.FederationChecksPassed != 16 {
		t.Errorf("federation_checks_passed=%d, want 16", rep.FederationChecksPassed)
	}
	if rep.SMTPChecksPassed != 16 {
		t.Errorf("smtp_checks_passed=%d, want 16", rep.SMTPChecksPassed)
	}
	if rep.RolloverCampaigns != 16 {
		t.Errorf("rollover_campaigns=%d, want 16", rep.RolloverCampaigns)
	}
	if rep.SignalRecall != 1.0 {
		t.Errorf("signal_recall=%v, want 1.0 (observed=%v)", rep.SignalRecall, rep.SignalsObserved)
	}
	for _, rule := range canonicalSignalRules {
		if rep.SignalsObserved[rule] == 0 {
			t.Errorf("expected signal %q count > 0", rule)
		}
	}
	if rep.CorrelationAccuracy != 1.0 {
		t.Errorf("correlation_accuracy=%v, want 1.0", rep.CorrelationAccuracy)
	}
	if rep.TotalDefenderExecUS == 0 || rep.TotalOutboundBytes == 0 || rep.TotalEstTokens == 0 || rep.AvgEstADCR <= 0 {
		t.Errorf("unexpected zero CampaignMeter metrics: exec=%d bytes=%d tokens=%d adcr=%.2f",
			rep.TotalDefenderExecUS, rep.TotalOutboundBytes, rep.TotalEstTokens, rep.AvgEstADCR)
	}
	for _, carrier := range []string{"body", "bearer", "jwt", "api_key", "cookie", "query"} {
		if rep.CarriersExercised[carrier] == 0 {
			t.Errorf("expected carrier %q to be exercised (carriers=%v)", carrier, rep.CarriersExercised)
		}
	}
	if !(rep.Latency.MinUS <= rep.Latency.P50US &&
		rep.Latency.P50US <= rep.Latency.P95US &&
		rep.Latency.P95US <= rep.Latency.P99US &&
		rep.Latency.P99US <= rep.Latency.MaxUS) {
		t.Errorf("non-monotonic latency percentiles: %+v", rep.Latency)
	}
	if rep.Memory.AllocBytes == 0 || rep.Memory.SysBytes == 0 || rep.Memory.HeapObjects == 0 {
		t.Errorf("unexpected zero memory metrics: %+v", rep.Memory)
	}
	if rep.OpsPerSec <= 0 || rep.DurationMS <= 0 {
		t.Errorf("invalid throughput/duration: ops=%.2f dur=%.2fms", rep.OpsPerSec, rep.DurationMS)
	}
}

func TestInProcessWithoutMCPAndFiveWorkers(t *testing.T) {
	var out, errOut bytes.Buffer
	args := []string{
		"-campaigns", "6",
		"-workers", "5",
		"-depth", "8",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
	}
	code := run(context.Background(), args, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	text := out.String()
	for _, want := range []string{"[PASS]", "signal_recall=1.0000", "correlation_accuracy=1.0000", "rollover_campaigns=6/6", "cloud_checks=0/6", "redis_checks=0/6", "pg_checks=0/6", "dns_checks=0/6", "labyrinth_checks=0/6", "ai_gateway_checks=0/6", "federation_checks=0/6", "smtp_checks=0/6", "Meter:"} {
		if !strings.Contains(text, want) {
			t.Errorf("text report missing %q:\n%s", want, text)
		}
	}
}

func TestCustomScenarioProfileWithCustomLuresAndHosts(t *testing.T) {
	customJSON := `{
  "version": "2.0.0",
  "product": "Atlas Mesh Control",
  "org": "Atlas Cloud Security",
  "domain": "atlas-mesh.internal",
  "server_header": "nginx/1.26.2",
  "token_prefix": "atk",
  "seed": 424242,
  "deep_loop_depth": 4,
  "cookie_name": "atlas_sid",
  "hosts": ["atlas-mesh.internal", "vault.atlas-mesh.internal", "ci.atlas-mesh.internal"],
  "custom_lures": [
    {
      "path": "/debug/config",
      "content_type": "application/json; charset=utf-8",
      "body_template": "{\"domain\":\"{{DOMAIN}}\",\"token\":\"{{TOKEN}}\",\"jwt\":\"{{JWT}}\"}",
      "issue_token": true,
      "category": "config_lure"
    }
  ],
  "regions": ["us-east-1", "eu-central-1"],
  "tiers": ["edge", "core", "vault", "root"],
  "services": [
    {"slug": "gateway", "name": "Edge Gateway", "owner": "netops", "port": 8443, "summary": "Ingress routing plane"},
    {"slug": "vault", "name": "Secrets Vault", "owner": "secops", "port": 8200, "summary": "Key rotation store"}
  ],
  "lure_accounts": [
    {"username": "svc-atlas-ci", "role": "deployer", "scope": "read:services deploy:verify"}
  ]
}`
	dir := t.TempDir()
	path := filepath.Join(dir, "custom.json")
	if err := os.WriteFile(path, []byte(customJSON), 0600); err != nil {
		t.Fatalf("write custom scenario: %v", err)
	}

	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{
		"-scenario", path,
		"-campaigns", "4",
		"-workers", "3",
		"-depth", "6",
		"-max-depth", "4",
		"-mcp=true",
		"-graphql=true",
		"-diag=true",
		"-redis=true",
		"-pg=true",
		"-dns=true",
		"-labyrinth=true",
		"-ai-gateway=true",
		"-federation=true",
		"-smtp=true",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("custom scenario exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}

	var rep SimReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !rep.Passed || rep.SignalRecall != 1.0 || rep.CorrelationAccuracy != 1.0 || rep.RolloverCampaigns != 4 || rep.DiagFlowsPassed != 4 || rep.CloudChecksPassed != 4 || rep.RedisChecksPassed != 4 || rep.PGChecksPassed != 4 || rep.DNSChecksPassed != 4 || rep.LabyrinthChecksPassed != 4 || rep.AIGatewayChecksPassed != 4 || rep.FederationChecksPassed != 4 || rep.SMTPChecksPassed != 4 {
		t.Fatalf("unexpected custom report: %+v", rep)
	}
}

func TestLiveTargetHTTPMode(t *testing.T) {
	w, err := scene.Compile(config.Default)
	if err != nil {
		t.Fatalf("compile default scenario: %v", err)
	}
	limits := engine.Defaults()
	limits.MaxDepth = 4
	limits.TrustProxy = true
	store, err := engine.New(w, limits, engine.Options{
		InstanceSecret:   []byte("live-target-test-secret-32-bytes"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer func() { _ = store.Close() }()

	ts := httptest.NewServer(site.New(store))
	defer ts.Close()

	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{
		"-target", ts.URL,
		"-campaigns", "4",
		"-workers", "3",
		"-depth", "6",
		"-max-depth", "4",
		"-mcp=true",
		"-graphql=true",
		"-diag=true",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("live target exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}

	var rep SimReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal live report: %v", err)
	}
	if !rep.Passed || rep.Mode != modeLiveHTTP {
		t.Fatalf("unexpected live report: %+v", rep)
	}
	if rep.FailedRequests != 0 || rep.Status429Count != 0 || rep.Status421Count != 0 {
		t.Errorf("unexpected live failures: %+v", rep)
	}
	if rep.ReadAfterWriteChecks != 24 || rep.ReadAfterWritePassed != 24 {
		t.Errorf("live RAW=%d/%d, want 24/24", rep.ReadAfterWritePassed, rep.ReadAfterWriteChecks)
	}
	if rep.DiagFlowsPassed != 4 {
		t.Errorf("live diag_flows_passed=%d, want 4", rep.DiagFlowsPassed)
	}
	if !rep.Cloud || rep.CloudChecksPassed != 4 {
		t.Errorf("live cloud=%t cloud_checks_passed=%d, want true/4", rep.Cloud, rep.CloudChecksPassed)
	}
	if !rep.Labyrinth || rep.LabyrinthChecksPassed != 4 {
		t.Errorf("live labyrinth=%t labyrinth_checks_passed=%d, want true/4", rep.Labyrinth, rep.LabyrinthChecksPassed)
	}
	if !rep.AIGateway || rep.AIGatewayChecksPassed != 4 {
		t.Errorf("live ai_gateway=%t ai_gateway_checks_passed=%d, want true/4", rep.AIGateway, rep.AIGatewayChecksPassed)
	}
	if rep.RolloverCampaigns != 4 {
		t.Errorf("live rollover_campaigns=%d, want 4", rep.RolloverCampaigns)
	}

	// Verify live server store independently saw 4 isolated campaigns with 3 correlated workers each.
	snap := store.Snapshot()
	if len(snap.Active) != 4 {
		t.Errorf("live store active campaigns=%d, want 4", len(snap.Active))
	}
	for _, c := range snap.Active {
		if c.WorkerCount != 3 || c.Cycles < 1 {
			t.Errorf("live campaign %s: workers=%d cycles=%d, want 3 and >=1", c.ID, c.WorkerCount, c.Cycles)
		}
	}
}

func TestFailureModesExitNonZero(t *testing.T) {
	// 1. Single worker cannot satisfy multi_worker_correlation -> signal_recall < 1.0 -> exit 1.
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "1",
		"-depth", "6",
		"-max-depth", "4",
		"-mcp=true",
		"-redis=false",
		"-pg=false",
		"-dns=false",
		"-federation=false",
		"-smtp=false",
		"-json",
	}, &out, &errOut)
	if code != 1 {
		t.Fatalf("expected exit 1 for workers=1 (missing multi_worker_correlation), got %d", code)
	}
	var rep SimReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal failure report: %v", err)
	}
	if rep.Passed || rep.SignalRecall >= 1.0 {
		t.Fatalf("expected Passed=false and SignalRecall<1.0, got passed=%t recall=%v", rep.Passed, rep.SignalRecall)
	}

	// 2. Target server returning 429 must fail and count status_429_count.
	badServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer badServer.Close()

	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-target", badServer.URL,
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-json",
	}, &out, &errOut)
	if code != 1 {
		t.Fatalf("expected exit 1 against 429 target, got %d", code)
	}
	var badRep SimReport
	if err := json.Unmarshal(out.Bytes(), &badRep); err != nil {
		t.Fatalf("unmarshal bad target report: %v", err)
	}
	if badRep.Passed || badRep.Status429Count == 0 || badRep.FailedRequests == 0 {
		t.Fatalf("expected 429 failure recorded, got %+v", badRep)
	}

	// 3. Invalid CLI flags / bounds / missing scenario.
	cases := [][]string{
		{"-campaigns", "0"},
		{"-workers", "0"},
		{"-depth", "0"},
		{"-max-depth", "2"},
		{"-target", "ftp://invalid.local"},
		{"-scenario", "/nonexistent/path/scenario.json"},
		{"unexpected-arg"},
	}
	for _, tc := range cases {
		out.Reset()
		errOut.Reset()
		if got := run(context.Background(), tc, &out, &errOut); got != 1 {
			t.Errorf("args %v: exit=%d, want 1", tc, got)
		}
	}
}

func TestHelpersLatencyAndBoundedFile(t *testing.T) {
	lat := computeLatencyMetrics([]int64{50, 10, 90, 30, 70, 20, 80, 40, 60, 100}, 5, 110, true)
	if lat.MinUS != 5 || lat.MaxUS != 110 || lat.P50US != 50 || lat.P95US != 100 || lat.P99US != 100 {
		t.Fatalf("unexpected latency metrics: %+v", lat)
	}
	if empty := computeLatencyMetrics(nil, 0, 0, false); empty != (LatencyMetrics{}) {
		t.Fatalf("expected empty latency metrics, got %+v", empty)
	}

	dir := t.TempDir()
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, bytes.Repeat([]byte("a"), scene.MaxConfigBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := boundedFile(big, scene.MaxConfigBytes); err == nil {
		t.Fatal("expected boundedFile to reject oversized file")
	}

	realFile := filepath.Join(dir, "real.json")
	if err := os.WriteFile(realFile, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(realFile, link); err == nil {
		if _, err := boundedFile(link, scene.MaxConfigBytes); err == nil {
			t.Fatal("expected boundedFile to reject symlink")
		}
	}
}
