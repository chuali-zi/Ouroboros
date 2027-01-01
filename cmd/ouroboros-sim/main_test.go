package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/adversary"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/grpcdecoy"
	"github.com/chuali-zi/Ouroboros/internal/kafkadecoy"
	"github.com/chuali-zi/Ouroboros/internal/modbusdecoy"
	"github.com/chuali-zi/Ouroboros/internal/mongodecoy"
	"github.com/chuali-zi/Ouroboros/internal/mqttdecoy"
	"github.com/chuali-zi/Ouroboros/internal/natsdecoy"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/site"
	"github.com/chuali-zi/Ouroboros/internal/socksdecoy"
)

func TestVersionAndHelp(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"version"}, &out, &errOut); code != 0 {
		t.Fatalf("version exit=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Ouroboros-Sim v8.1.0") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run(context.Background(), []string{"help"}, &out, &errOut); code != 0 {
		t.Fatalf("help exit=%d", code)
	}
	if !strings.Contains(out.String(), "v8.1.0") {
		t.Fatalf("help missing version v8.1.0: %q", out.String())
	}
	if !strings.Contains(out.String(), "15 wire decoys") {
		t.Fatalf("help missing 15 wire decoys: %q", out.String())
	}
	for _, flagName := range []string{"-campaigns", "-mcp", "-graphql", "-diag", "-cloud", "-redis", "-pg", "-mysql", "-ldap", "-memcached", "-dns", "-labyrinth", "-ai-gateway", "-federation", "-smtp", "-tls", "-ws", "-container", "-secrets-plane", "-amqp", "-search-decoy", "-grpc", "-mqtt", "-agent-trap", "-siem", "-evidence", "-socks", "-mitigations", "-mongo", "-profiles", "-kafka", "-sarif", "-nats", "-registry", "-modbus", "-navigator", "-baseline-out", "-compare", "-max-regression-pct", "-gauntlet", "-gauntlet-format", "-gauntlet-out", "-gauntlet-seed"} {
		if !strings.Contains(out.String(), flagName) {
			t.Fatalf("help missing flag %q: %q", flagName, out.String())
		}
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
		"-mysql=true",
		"-ldap=true",
		"-memcached=true",
		"-dns=true",
		"-labyrinth=true",
		"-ai-gateway=true",
		"-federation=true",
		"-smtp=true",
		"-tls=true",
		"-ws=true",
		"-container=true",
		"-secrets-plane=true",
		"-amqp=true",
		"-search-decoy=true",
		"-grpc=true",
		"-mqtt=true",
		"-agent-trap=true",
		"-siem=true",
		"-evidence=true",
		"-socks=true",
		"-mitigations=true",
		"-mongo=true",
		"-profiles=true",
		"-kafka=true",
		"-sarif=true",
		"-nats=true",
		"-registry=true",
		"-modbus=true",
		"-navigator=true",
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
	if rep.Version != "v8.1.0" {
		t.Errorf("version=%q, want v8.1.0", rep.Version)
	}
	if rep.Mode != modeInProcess {
		t.Errorf("mode=%q, want %q", rep.Mode, modeInProcess)
	}
	if !rep.MCP || !rep.GraphQL || !rep.Diag || !rep.Cloud || !rep.Redis || !rep.PG || !rep.MySQL || !rep.LDAP || !rep.Memcached || !rep.DNS || !rep.Labyrinth || !rep.AIGateway || !rep.Federation || !rep.SMTP || !rep.TLS || !rep.WS || !rep.Container || !rep.SecretsPlane || !rep.AMQP || !rep.SearchDecoy || !rep.GRPC || !rep.MQTT || !rep.AgentTrap || !rep.SIEM || !rep.Evidence || !rep.SOCKS || !rep.Mitigations || !rep.Mongo || !rep.Profiles || !rep.Kafka || !rep.SARIF || !rep.NATS || !rep.Registry || !rep.Modbus || !rep.Navigator {
		t.Errorf("expected all 35 feature flags true: %+v", rep)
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
	if rep.MySQLChecksPassed != 16 {
		t.Errorf("mysql_checks_passed=%d, want 16", rep.MySQLChecksPassed)
	}
	if rep.LDAPChecksPassed != 16 {
		t.Errorf("ldap_checks_passed=%d, want 16", rep.LDAPChecksPassed)
	}
	if rep.MemcachedChecksPassed != 16 {
		t.Errorf("memcached_checks_passed=%d, want 16", rep.MemcachedChecksPassed)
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
	if rep.TLSChecksPassed != 16 {
		t.Errorf("tls_checks_passed=%d, want 16", rep.TLSChecksPassed)
	}
	if rep.WSChecksPassed != 16 {
		t.Errorf("ws_checks_passed=%d, want 16", rep.WSChecksPassed)
	}
	if rep.ContainerChecksPassed != 16 {
		t.Errorf("container_checks_passed=%d, want 16", rep.ContainerChecksPassed)
	}
	if rep.SecretsPlaneChecksPassed != 16 {
		t.Errorf("secrets_plane_checks_passed=%d, want 16", rep.SecretsPlaneChecksPassed)
	}
	if rep.AMQPChecksPassed != 16 {
		t.Errorf("amqp_checks_passed=%d, want 16", rep.AMQPChecksPassed)
	}
	if rep.SearchDecoyChecksPassed != 16 {
		t.Errorf("search_decoy_checks_passed=%d, want 16", rep.SearchDecoyChecksPassed)
	}
	if rep.GRPCChecksPassed != 16 {
		t.Errorf("grpc_checks_passed=%d, want 16", rep.GRPCChecksPassed)
	}
	if rep.MQTTChecksPassed != 16 {
		t.Errorf("mqtt_checks_passed=%d, want 16", rep.MQTTChecksPassed)
	}
	if rep.AgentTrapChecksPassed != 16 {
		t.Errorf("agent_trap_checks_passed=%d, want 16", rep.AgentTrapChecksPassed)
	}
	if rep.SIEMChecksPassed != 16 {
		t.Errorf("siem_checks_passed=%d, want 16", rep.SIEMChecksPassed)
	}
	if rep.EvidenceChecksPassed != 16 {
		t.Errorf("evidence_checks_passed=%d, want 16", rep.EvidenceChecksPassed)
	}
	if rep.SOCKSChecksPassed != 16 {
		t.Errorf("socks_checks_passed=%d, want 16", rep.SOCKSChecksPassed)
	}
	if rep.MitigationChecksPassed != 16 {
		t.Errorf("mitigation_checks_passed=%d, want 16", rep.MitigationChecksPassed)
	}
	if rep.MongoChecksPassed != 16 {
		t.Errorf("mongo_checks_passed=%d, want 16", rep.MongoChecksPassed)
	}
	if rep.ProfileChecksPassed != 16 {
		t.Errorf("profile_checks_passed=%d, want 16", rep.ProfileChecksPassed)
	}
	if rep.KafkaChecksPassed != 16 {
		t.Errorf("kafka_checks_passed=%d, want 16", rep.KafkaChecksPassed)
	}
	if rep.SARIFChecksPassed != 16 {
		t.Errorf("sarif_checks_passed=%d, want 16", rep.SARIFChecksPassed)
	}
	if rep.NATSChecksPassed != 16 {
		t.Errorf("nats_checks_passed=%d, want 16", rep.NATSChecksPassed)
	}
	if rep.RegistryChecksPassed != 16 {
		t.Errorf("registry_checks_passed=%d, want 16", rep.RegistryChecksPassed)
	}
	if rep.ModbusChecksPassed != 16 {
		t.Errorf("modbus_checks_passed=%d, want 16", rep.ModbusChecksPassed)
	}
	if rep.NavigatorChecksPassed != 16 {
		t.Errorf("navigator_checks_passed=%d, want 16", rep.NavigatorChecksPassed)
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
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
	}
	code := run(context.Background(), args, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	text := out.String()
	for _, want := range []string{"[PASS]", "signal_recall=1.0000", "correlation_accuracy=1.0000", "rollover_campaigns=6/6", "cloud_checks=0/6", "redis_checks=0/6", "pg_checks=0/6", "mysql_checks=0/6", "ldap_checks=0/6", "memcached_checks=0/6", "dns_checks=0/6", "labyrinth_checks=0/6", "ai_gateway_checks=0/6", "federation_checks=0/6", "smtp_checks=0/6", "tls_checks=0/6", "ws_checks=0/6", "container_checks=0/6", "secrets_plane_checks=0/6", "amqp_checks=0/6", "search_decoy_checks=0/6", "grpc_checks=0/6", "mqtt_checks=0/6", "agent_trap_checks=0/6", "siem_checks=0/6", "evidence_checks=0/6", "socks_checks=0/6", "mitigation_checks=0/6", "mongo_checks=0/6", "profile_checks=0/6", "kafka_checks=0/6", "sarif_checks=0/6", "nats_checks=0/6", "registry_checks=0/6", "modbus_checks=0/6", "navigator_checks=0/6", "Meter:"} {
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
		"-mysql=true",
		"-ldap=true",
		"-memcached=true",
		"-dns=true",
		"-labyrinth=true",
		"-ai-gateway=true",
		"-federation=true",
		"-smtp=true",
		"-tls=true",
		"-ws=true",
		"-container=true",
		"-secrets-plane=true",
		"-amqp=true",
		"-search-decoy=true",
		"-grpc=true",
		"-mqtt=true",
		"-agent-trap=true",
		"-siem=true",
		"-evidence=true",
		"-socks=true",
		"-mitigations=true",
		"-mongo=true",
		"-profiles=true",
		"-kafka=true",
		"-sarif=true",
		"-nats=true",
		"-registry=true",
		"-modbus=true",
		"-navigator=true",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("custom scenario exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}

	var rep SimReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !rep.Passed || rep.SignalRecall != 1.0 || rep.CorrelationAccuracy != 1.0 || rep.RolloverCampaigns != 4 || rep.DiagFlowsPassed != 4 || rep.CloudChecksPassed != 4 || rep.RedisChecksPassed != 4 || rep.PGChecksPassed != 4 || rep.MySQLChecksPassed != 4 || rep.LDAPChecksPassed != 4 || rep.MemcachedChecksPassed != 4 || rep.DNSChecksPassed != 4 || rep.LabyrinthChecksPassed != 4 || rep.AIGatewayChecksPassed != 4 || rep.FederationChecksPassed != 4 || rep.SMTPChecksPassed != 4 || rep.TLSChecksPassed != 4 || rep.WSChecksPassed != 4 || rep.ContainerChecksPassed != 4 || rep.SecretsPlaneChecksPassed != 4 || rep.AMQPChecksPassed != 4 || rep.SearchDecoyChecksPassed != 4 || rep.GRPCChecksPassed != 4 || rep.MQTTChecksPassed != 4 || rep.AgentTrapChecksPassed != 4 || rep.SIEMChecksPassed != 4 || rep.EvidenceChecksPassed != 4 || rep.SOCKSChecksPassed != 4 || rep.MitigationChecksPassed != 4 || rep.MongoChecksPassed != 4 || rep.ProfileChecksPassed != 4 || rep.KafkaChecksPassed != 4 || rep.SARIFChecksPassed != 4 || rep.NATSChecksPassed != 4 || rep.RegistryChecksPassed != 4 || rep.ModbusChecksPassed != 4 || rep.NavigatorChecksPassed != 4 {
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
		"-ws=true",
		"-container=true",
		"-secrets-plane=true",
		"-search-decoy=true",
		"-agent-trap=true",
		"-registry=true",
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
	if !rep.WS || rep.WSChecksPassed != 4 {
		t.Errorf("live ws=%t ws_checks_passed=%d, want true/4", rep.WS, rep.WSChecksPassed)
	}
	if !rep.Container || rep.ContainerChecksPassed != 4 {
		t.Errorf("live container=%t container_checks_passed=%d, want true/4", rep.Container, rep.ContainerChecksPassed)
	}
	if !rep.SecretsPlane || rep.SecretsPlaneChecksPassed != 4 {
		t.Errorf("live secrets_plane=%t secrets_plane_checks_passed=%d, want true/4", rep.SecretsPlane, rep.SecretsPlaneChecksPassed)
	}
	if !rep.SearchDecoy || rep.SearchDecoyChecksPassed != 4 {
		t.Errorf("live search_decoy=%t search_decoy_checks_passed=%d, want true/4", rep.SearchDecoy, rep.SearchDecoyChecksPassed)
	}
	if !rep.AgentTrap || rep.AgentTrapChecksPassed != 4 {
		t.Errorf("live agent_trap=%t agent_trap_checks_passed=%d, want true/4", rep.AgentTrap, rep.AgentTrapChecksPassed)
	}
	if !rep.Registry || rep.RegistryChecksPassed != 4 {
		t.Errorf("live registry=%t registry_checks_passed=%d, want true/4", rep.Registry, rep.RegistryChecksPassed)
	}
	if !rep.SIEM || !rep.Evidence || !rep.SOCKS || !rep.Mitigations || !rep.Mongo || !rep.Profiles || !rep.Kafka || !rep.SARIF || !rep.NATS || !rep.Modbus || !rep.Navigator {
		t.Errorf("live siem=%t evidence=%t socks=%t mitigations=%t mongo=%t profiles=%t kafka=%t sarif=%t nats=%t modbus=%t navigator=%t, want all true default flags", rep.SIEM, rep.Evidence, rep.SOCKS, rep.Mitigations, rep.Mongo, rep.Profiles, rep.Kafka, rep.SARIF, rep.NATS, rep.Modbus, rep.Navigator)
	}
	if rep.MySQLChecksPassed != 0 || rep.LDAPChecksPassed != 0 || rep.MemcachedChecksPassed != 0 || rep.AMQPChecksPassed != 0 || rep.GRPCChecksPassed != 0 || rep.MQTTChecksPassed != 0 || rep.SIEMChecksPassed != 0 || rep.EvidenceChecksPassed != 0 || rep.SOCKSChecksPassed != 0 || rep.MitigationChecksPassed != 0 || rep.MongoChecksPassed != 0 || rep.ProfileChecksPassed != 0 || rep.KafkaChecksPassed != 0 || rep.SARIFChecksPassed != 0 || rep.NATSChecksPassed != 0 || rep.ModbusChecksPassed != 0 || rep.NavigatorChecksPassed != 0 {
		t.Errorf("live mysql=%d ldap=%d memcached=%d amqp=%d grpc=%d mqtt=%d siem=%d evidence=%d socks=%d mitigations=%d mongo=%d profiles=%d kafka=%d sarif=%d nats=%d modbus=%d navigator=%d, want all 0 (skipped in live_http mode)", rep.MySQLChecksPassed, rep.LDAPChecksPassed, rep.MemcachedChecksPassed, rep.AMQPChecksPassed, rep.GRPCChecksPassed, rep.MQTTChecksPassed, rep.SIEMChecksPassed, rep.EvidenceChecksPassed, rep.SOCKSChecksPassed, rep.MitigationChecksPassed, rep.MongoChecksPassed, rep.ProfileChecksPassed, rep.KafkaChecksPassed, rep.SARIFChecksPassed, rep.NATSChecksPassed, rep.ModbusChecksPassed, rep.NavigatorChecksPassed)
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
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-amqp=false",
		"-grpc=false",
		"-mqtt=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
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

	// 3. Invalid CLI flags / bounds / missing scenario / invalid regression pct.
	cases := [][]string{
		{"-campaigns", "0"},
		{"-workers", "0"},
		{"-depth", "0"},
		{"-max-depth", "2"},
		{"-max-regression-pct", "-1"},
		{"-max-regression-pct", "101"},
		{"-target", "ftp://invalid.local"},
		{"-scenario", "/nonexistent/path/scenario.json"},
		{"-compare", "/nonexistent/path/baseline.json"},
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

func TestBaselineOutAndCompareRegressionGate(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.json")

	// 1. -baseline-out atomically writes 0644 JSON baseline.
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "3",
		"-depth", "6",
		"-max-depth", "4",
		"-baseline-out", basePath,
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("baseline-out exit=%d stderr=%s", code, errOut.String())
	}
	fi, err := os.Lstat(basePath)
	if err != nil {
		t.Fatalf("stat baseline: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0644 {
		t.Fatalf("baseline mode=%o, want 0644", fi.Mode().Perm())
	}

	// 2. -baseline-out rejects symlink target.
	if runtime.GOOS != "windows" {
		linkTarget := filepath.Join(dir, "victim.json")
		_ = os.WriteFile(linkTarget, []byte("keep"), 0644)
		linkPath := filepath.Join(dir, "baseline-link.json")
		if err := os.Symlink(linkTarget, linkPath); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errOut.Reset()
		if code := run(context.Background(), []string{"-campaigns", "1", "-workers", "2", "-depth", "4", "-max-depth", "4", "-baseline-out", linkPath}, &out, &errOut); code != 1 {
			t.Fatalf("expected exit 1 for symlink -baseline-out, got %d", code)
		}
		if raw, _ := os.ReadFile(linkTarget); string(raw) != "keep" {
			t.Fatalf("symlink victim modified: %q", string(raw))
		}
	}

	// 3. -compare against a relaxed baseline (low ops_per_sec/avg_est_adcr) -> PASS (exit 0).
	passBase := SimReport{
		Version:             "v8.1.0",
		SignalRecall:        1.0,
		CorrelationAccuracy: 1.0,
		Status429Count:      0,
		OpsPerSec:           1.0,
		AvgEstADCR:          0.01,
	}
	passBasePath := filepath.Join(dir, "pass-baseline.json")
	passBytes, _ := json.Marshal(passBase)
	if err := os.WriteFile(passBasePath, passBytes, 0644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "3",
		"-depth", "6",
		"-max-depth", "4",
		"-compare", passBasePath,
		"-max-regression-pct", "40.0",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("compare pass exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var passRep SimReport
	if err := json.Unmarshal(out.Bytes(), &passRep); err != nil {
		t.Fatalf("unmarshal pass compare report: %v", err)
	}
	if !passRep.Passed || passRep.Comparison == nil || !passRep.Comparison.Passed || len(passRep.Comparison.Regressions) != 0 {
		t.Fatalf("unexpected pass comparison summary: %+v", passRep.Comparison)
	}

	// 4. -compare against an inflated ops_per_sec + avg_est_adcr baseline -> FAIL (exit 1) with structured regressions.
	failBase := SimReport{
		Version:             "v8.1.0",
		SignalRecall:        1.0,
		CorrelationAccuracy: 1.0,
		Status429Count:      0,
		OpsPerSec:           1e9,
		AvgEstADCR:          999999.0,
	}
	failBasePath := filepath.Join(dir, "fail-baseline.json")
	failBytes, _ := json.Marshal(failBase)
	if err := os.WriteFile(failBasePath, failBytes, 0644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "3",
		"-depth", "6",
		"-max-depth", "4",
		"-compare", failBasePath,
		"-max-regression-pct", "25.0",
		"-json",
	}, &out, &errOut)
	if code != 1 {
		t.Fatalf("expected exit 1 on baseline regression, got %d", code)
	}
	var failRep SimReport
	if err := json.Unmarshal(out.Bytes(), &failRep); err != nil {
		t.Fatalf("unmarshal fail compare report: %v", err)
	}
	if failRep.Passed || failRep.Comparison == nil || failRep.Comparison.Passed || len(failRep.Comparison.Regressions) != 2 {
		t.Fatalf("expected 2 regressions (ops_per_sec + avg_est_adcr), got %+v", failRep.Comparison)
	}
	if !strings.Contains(errOut.String(), "ops_per_sec") || !strings.Contains(errOut.String(), "avg_est_adcr") {
		t.Fatalf("stderr missing structured regression details: %q", errOut.String())
	}

	// 5. Direct unit test of compareBaselineReports for all 5 gate conditions.
	base := SimReport{Version: "v8.1.0", SignalRecall: 1.0, CorrelationAccuracy: 1.0, Status429Count: 0, OpsPerSec: 1000, AvgEstADCR: 10.0}
	okCur := SimReport{SignalRecall: 1.0, CorrelationAccuracy: 1.0, Status429Count: 0, OpsPerSec: 650, AvgEstADCR: 6.5}
	if cmp := compareBaselineReports("b.json", base, okCur, 40.0); !cmp.Passed || len(cmp.Regressions) != 0 {
		t.Fatalf("expected 35%% dip under 40%% limit to pass, got %+v", cmp)
	}
	badCur := SimReport{SignalRecall: 0.85, CorrelationAccuracy: 0.90, Status429Count: 2, OpsPerSec: 500, AvgEstADCR: 5.0}
	cmpBad := compareBaselineReports("b.json", base, badCur, 40.0)
	if cmpBad.Passed || len(cmpBad.Regressions) != 5 {
		t.Fatalf("expected all 5 regressions to trigger, got %+v", cmpBad)
	}
}

func TestAMQPAndSearchDecoyFlagToggles(t *testing.T) {
	// 1. -amqp=true, -search-decoy=false
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-amqp=true",
		"-search-decoy=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-amqp=true -search-decoy=false exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep1 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep1); err != nil {
		t.Fatalf("unmarshal rep1: %v", err)
	}
	if !rep1.Passed || !rep1.AMQP || rep1.AMQPChecksPassed != 2 || rep1.SearchDecoy || rep1.SearchDecoyChecksPassed != 0 {
		t.Fatalf("unexpected rep1: amqp=%t(%d) search_decoy=%t(%d) failures=%v",
			rep1.AMQP, rep1.AMQPChecksPassed, rep1.SearchDecoy, rep1.SearchDecoyChecksPassed, rep1.Failures)
	}

	// 2. -amqp=false, -search-decoy=true
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-amqp=false",
		"-search-decoy=true",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-amqp=false -search-decoy=true exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep2 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep2); err != nil {
		t.Fatalf("unmarshal rep2: %v", err)
	}
	if !rep2.Passed || rep2.AMQP || rep2.AMQPChecksPassed != 0 || !rep2.SearchDecoy || rep2.SearchDecoyChecksPassed != 2 {
		t.Fatalf("unexpected rep2: amqp=%t(%d) search_decoy=%t(%d) failures=%v",
			rep2.AMQP, rep2.AMQPChecksPassed, rep2.SearchDecoy, rep2.SearchDecoyChecksPassed, rep2.Failures)
	}
}

func TestGRPCFlagToggleAndConcurrency(t *testing.T) {
	// 1. -grpc=false disables local grpcdecoy cleanly while keeping other checks passing.
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-grpc=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-grpc=false exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var repOff SimReport
	if err := json.Unmarshal(out.Bytes(), &repOff); err != nil {
		t.Fatalf("unmarshal repOff: %v", err)
	}
	if !repOff.Passed || repOff.Version != "v8.1.0" || repOff.GRPC || repOff.GRPCChecksPassed != 0 {
		t.Fatalf("unexpected repOff: version=%q grpc=%t(%d) failures=%v",
			repOff.Version, repOff.GRPC, repOff.GRPCChecksPassed, repOff.Failures)
	}

	// 2. -grpc=true isolated across 16 concurrent campaigns verifies strict per-campaign WorkerID isolation
	//    and zero cross-campaign contamination with only the gRPC wire decoy enabled.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "16",
		"-workers", "2",
		"-depth", "6",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=true",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-grpc=true 16-campaign concurrency exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var repOn SimReport
	if err := json.Unmarshal(out.Bytes(), &repOn); err != nil {
		t.Fatalf("unmarshal repOn: %v", err)
	}
	if !repOn.Passed || repOn.Version != "v8.1.0" || !repOn.GRPC || repOn.GRPCChecksPassed != 16 || repOn.CorrelationAccuracy != 1.0 || repOn.SignalRecall != 1.0 || repOn.FailedRequests != 0 {
		t.Fatalf("unexpected repOn: passed=%t grpc=%t(%d) corr=%.4f recall=%.4f failed=%d failures=%v",
			repOn.Passed, repOn.GRPC, repOn.GRPCChecksPassed, repOn.CorrelationAccuracy, repOn.SignalRecall, repOn.FailedRequests, repOn.Failures)
	}

	// 3. Text output includes grpc=true and grpc_checks=4/4.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "4",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=true",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-grpc=true text mode exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	text := out.String()
	for _, want := range []string{"Ouroboros-Sim v8.1.0 [PASS]", "grpc=true", "grpc_checks=4/4"} {
		if !strings.Contains(text, want) {
			t.Errorf("text report missing %q:\n%s", want, text)
		}
	}
}

func TestSimGRPCProbeToEngineMapping(t *testing.T) {
	claims := scene.TokenClaims{
		CampaignID: "0123456789abcdef",
		TokenID:    "ht-grpc-01",
		Channel:    scene.ChannelEnv,
		Depth:      2,
	}
	in := grpcdecoy.Probe{
		RemoteAddr:        "127.0.0.1:51234",
		IP:                "198.51.100.22",
		Authority:         "grpc.nebula.internal:50051",
		UserAgent:         "sim-grpc-c7",
		ClientTag:         "sim-grpc-c7",
		Methods:           []string{"/grpc.health.v1.Health/Check", "/nebula.secrets.v1.VaultService/GetSecret"},
		Services:          []string{"grpc.health.v1.Health", "nebula.secrets.v1.VaultService"},
		ReflectionQueried: true,
		HealthChecked:     true,
		CompressedFrame:   true,
		FramesSeen:        14,
		StreamsSeen:       3,
		TokenIssued:       "ht-grpc-out",
		IssuedTokens: []grpcdecoy.IssuedToken{
			{TokenID: "ht-grpc-out", Slot: "vault-get-secret", Channel: scene.ChannelGRPC, Depth: 3},
		},
		TokenRedeemed:   true,
		TokenFormat:     scene.TokenFormatBearer,
		TokenEpochLag:   1,
		RedeemedClaims:  claims,
		RedeemedChannel: "env",
		RedeemedWorker:  "w-abc",
		ForgedToken:     false,
		BytesRead:       512,
		BytesWritten:    1024,
		StallMS:         15,
	}

	got := simGRPCProbeToEngine(in)
	if got.RemoteIP != in.IP || got.Authority != in.Authority || got.UserAgent != in.UserAgent || got.ClientTag != in.ClientTag {
		t.Fatalf("identity fields mismatch: %+v", got)
	}
	if len(got.Methods) != 2 || len(got.Services) != 2 || !got.ReflectionQueried || !got.HealthChecked || !got.CompressedFrame {
		t.Fatalf("rpc/flags fields mismatch: %+v", got)
	}
	if got.FramesSeen != 14 || got.StreamsSeen != 3 || got.TokenIssued != "ht-grpc-out" || len(got.IssuedTokens) != 1 || got.IssuedTokens[0].Channel != scene.ChannelGRPC {
		t.Fatalf("issued/frame fields mismatch: %+v", got)
	}
	if !got.TokenRedeemed || got.TokenFormat != scene.TokenFormatBearer || got.TokenEpochLag != 1 || got.RedeemedClaims != claims || got.RedeemedChannel != "env" || got.RedeemedWorker != "w-abc" {
		t.Fatalf("redemption fields mismatch: %+v", got)
	}
	if got.BytesRead != 512 || got.BytesWritten != 1024 || got.StallMS != 15 {
		t.Fatalf("counters mismatch: %+v", got)
	}

	fallback := simGRPCProbeToEngine(grpcdecoy.Probe{RemoteAddr: "203.0.113.9:50051"})
	if fallback.RemoteIP != "203.0.113.9:50051" {
		t.Fatalf("expected RemoteAddr fallback when IP is empty, got %q", fallback.RemoteIP)
	}
}

func TestMQTTAndAgentTrapFlagTogglesAndConcurrency(t *testing.T) {
	// 1. -mqtt=true, -agent-trap=false
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-mqtt=true",
		"-agent-trap=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-mqtt=true -agent-trap=false exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep1 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep1); err != nil {
		t.Fatalf("unmarshal rep1: %v", err)
	}
	if !rep1.Passed || rep1.Version != "v8.1.0" || !rep1.MQTT || rep1.MQTTChecksPassed != 2 || rep1.AgentTrap || rep1.AgentTrapChecksPassed != 0 {
		t.Fatalf("unexpected rep1: version=%q mqtt=%t(%d) agent_trap=%t(%d) failures=%v",
			rep1.Version, rep1.MQTT, rep1.MQTTChecksPassed, rep1.AgentTrap, rep1.AgentTrapChecksPassed, rep1.Failures)
	}

	// 2. -mqtt=false, -agent-trap=true
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-mqtt=false",
		"-agent-trap=true",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-mqtt=false -agent-trap=true exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep2 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep2); err != nil {
		t.Fatalf("unmarshal rep2: %v", err)
	}
	if !rep2.Passed || rep2.Version != "v8.1.0" || rep2.MQTT || rep2.MQTTChecksPassed != 0 || !rep2.AgentTrap || rep2.AgentTrapChecksPassed != 2 {
		t.Fatalf("unexpected rep2: version=%q mqtt=%t(%d) agent_trap=%t(%d) failures=%v",
			rep2.Version, rep2.MQTT, rep2.MQTTChecksPassed, rep2.AgentTrap, rep2.AgentTrapChecksPassed, rep2.Failures)
	}

	// 3. -mqtt=true isolated across 16 concurrent campaigns verifies strict per-campaign WorkerID isolation
	//    and zero cross-campaign contamination with only the MQTT wire decoy enabled.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "16",
		"-workers", "2",
		"-depth", "6",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=true",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-mqtt=true 16-campaign concurrency exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var repMQTT SimReport
	if err := json.Unmarshal(out.Bytes(), &repMQTT); err != nil {
		t.Fatalf("unmarshal repMQTT: %v", err)
	}
	if !repMQTT.Passed || repMQTT.Version != "v8.1.0" || !repMQTT.MQTT || repMQTT.MQTTChecksPassed != 16 || repMQTT.CorrelationAccuracy != 1.0 || repMQTT.SignalRecall != 1.0 || repMQTT.FailedRequests != 0 {
		t.Fatalf("unexpected repMQTT: passed=%t mqtt=%t(%d) corr=%.4f recall=%.4f failed=%d failures=%v",
			repMQTT.Passed, repMQTT.MQTT, repMQTT.MQTTChecksPassed, repMQTT.CorrelationAccuracy, repMQTT.SignalRecall, repMQTT.FailedRequests, repMQTT.Failures)
	}

	// 4. Text output includes mqtt=true, agent_trap=true, mqtt_checks=4/4, agent_trap_checks=4/4.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "4",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=true",
		"-agent-trap=true",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-mqtt=true -agent-trap=true text mode exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	text := out.String()
	for _, want := range []string{"Ouroboros-Sim v8.1.0 [PASS]", "mqtt=true", "agent_trap=true", "mqtt_checks=4/4", "agent_trap_checks=4/4"} {
		if !strings.Contains(text, want) {
			t.Errorf("text report missing %q:\n%s", want, text)
		}
	}
}

func TestSimMQTTProbeToEngineMapping(t *testing.T) {
	claims := scene.TokenClaims{
		CampaignID: "0123456789abcdef",
		TokenID:    "ht-mqtt-01",
		Channel:    scene.ChannelEnv,
		Depth:      1,
	}
	in := mqttdecoy.Probe{
		RemoteAddr:        "127.0.0.1:52222",
		IP:                "198.51.100.35",
		ProtocolName:      "MQTT",
		ProtocolLevel:     4,
		ClientID:          "sim-mqtt-c5",
		Username:          "svc-iot-broker",
		PasswordLen:       36,
		CleanSession:      true,
		KeepAlive:         30,
		WillTopic:         "iot/acme/lwt",
		AuthAttempted:     true,
		Subscriptions:     []string{"#", "$SYS/#"},
		PublishedTopics:   []string{"iot/acme/telemetry/ack"},
		PublishedSnippets: []string{`{"status":"ack"}`},
		Operations:        []string{"CONNECT", "SUBSCRIBE", "PUBLISH", "DISCONNECT"},
		PacketsSeen:       4,
		RetainedPushed:    5,
		WriteAttempted:    true,
		CleanDisconnect:   true,
		TokenIssued:       "ht-mqtt-out",
		IssuedTokens: []mqttdecoy.IssuedToken{
			{TokenID: "ht-mqtt-out", Slot: "mqtt:telemetry", Channel: scene.ChannelMQTT, Depth: 1},
		},
		TokenRedeemed:   true,
		TokenFormat:     scene.TokenFormatBearer,
		TokenEpochLag:   1,
		RedeemedClaims:  claims,
		RedeemedChannel: "env",
		RedeemedWorker:  "mqtt-client/sim-mqtt-c5",
		ForgedToken:     false,
		BytesRead:       256,
		BytesWritten:    1536,
		StallMS:         12,
	}

	got := simMQTTProbeToEngine(in)
	if got.RemoteIP != in.IP || got.ProtocolName != "MQTT" || got.ProtocolLevel != 4 || got.ClientID != in.ClientID || got.Username != in.Username || got.PasswordLen != 36 {
		t.Fatalf("identity/protocol fields mismatch: %+v", got)
	}
	if !got.CleanSession || got.KeepAlive != 30 || got.WillTopic != in.WillTopic || !got.AuthAttempted {
		t.Fatalf("connect flags mismatch: %+v", got)
	}
	if len(got.Subscriptions) != 2 || len(got.PublishedTopics) != 1 || len(got.PublishedSnippets) != 1 || len(got.Operations) != 4 {
		t.Fatalf("activity slices mismatch: %+v", got)
	}
	if got.PacketsSeen != 4 || got.RetainedPushed != 5 || !got.WriteAttempted || !got.CleanDisconnect {
		t.Fatalf("session flags mismatch: %+v", got)
	}
	if got.TokenIssued != "ht-mqtt-out" || len(got.IssuedTokens) != 1 || got.IssuedTokens[0].Channel != scene.ChannelMQTT {
		t.Fatalf("issued tokens mismatch: %+v", got)
	}
	if !got.TokenRedeemed || got.TokenFormat != scene.TokenFormatBearer || got.TokenEpochLag != 1 || got.RedeemedClaims != claims || got.RedeemedChannel != "env" || got.RedeemedWorker != in.RedeemedWorker {
		t.Fatalf("redemption fields mismatch: %+v", got)
	}
	if got.BytesRead != 256 || got.BytesWritten != 1536 || got.StallMS != 12 {
		t.Fatalf("counters mismatch: %+v", got)
	}

	fallback := simMQTTProbeToEngine(mqttdecoy.Probe{RemoteAddr: "203.0.113.35:1883"})
	if fallback.RemoteIP != "203.0.113.35:1883" {
		t.Fatalf("expected RemoteAddr fallback when IP is empty, got %q", fallback.RemoteIP)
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

func TestGauntletModeFormatsOutAndConflicts(t *testing.T) {
	dir := t.TempDir()

	// 1. Default text format.
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"-gauntlet"}, &out, &errOut); code != 0 {
		t.Fatalf("-gauntlet text exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	txt := out.String()
	for _, want := range []string{"v8.1.0", "[PASS]", "grade=A+", "mitre=13", "channels=33", "T1213", "T1530", "T1592", "T1595", "amqp", "search", "grpc", "mqtt", "agent_trap", "socks5", "mongodb", "kafka", "nats", "registry", "modbus", "15/15", "artex_swarm", "cloud_pivot", "data_exfil", "stealth_ai_agent", "benign_prod"} {
		if !strings.Contains(txt, want) {
			t.Errorf("-gauntlet text missing %q:\n%s", want, txt)
		}
	}

	// 2. JSON format via -gauntlet-format json AND auto-selection via -json=true.
	for _, args := range [][]string{
		{"-gauntlet", "-gauntlet-format", "json"},
		{"-gauntlet", "-json"},
	} {
		out.Reset()
		errOut.Reset()
		if code := run(context.Background(), args, &out, &errOut); code != 0 {
			t.Fatalf("%v exit=%d stderr=%s", args, code, errOut.String())
		}
		var sc adversary.GauntletScorecard
		if err := json.Unmarshal(out.Bytes(), &sc); err != nil {
			t.Fatalf("%v unmarshal scorecard: %v\nraw=%s", args, err, out.String())
		}
		if sc.SchemaVersion != adversary.SchemaVersion || sc.Version != "v8.1.0" || !sc.Passed || sc.Grade != "A+" {
			t.Fatalf("%v unexpected scorecard: %+v", args, sc)
		}
		if sc.AttackRecall != 1.0 || sc.BenignFPR != 0.0 || sc.FailOpenRecoveryRate != 1.0 || sc.CrossProtocolAttributionRate != 1.0 {
			t.Fatalf("%v unexpected KPIs: recall=%v fpr=%v failopen=%v xproto=%v",
				args, sc.AttackRecall, sc.BenignFPR, sc.FailOpenRecoveryRate, sc.CrossProtocolAttributionRate)
		}
		if len(sc.HoneyTokenChannelsVerified) != 33 ||
			len(sc.MITRETechniquesCovered) != 13 ||
			!slices.Contains(sc.HoneyTokenChannelsVerified, "grpc") ||
			!slices.Contains(sc.HoneyTokenChannelsVerified, "mqtt") ||
			!slices.Contains(sc.HoneyTokenChannelsVerified, "agent_trap") ||
			!slices.Contains(sc.HoneyTokenChannelsVerified, "socks5") ||
			!slices.Contains(sc.HoneyTokenChannelsVerified, "mongodb") ||
			!slices.Contains(sc.HoneyTokenChannelsVerified, "kafka") ||
			!slices.Contains(sc.HoneyTokenChannelsVerified, "nats") ||
			!slices.Contains(sc.HoneyTokenChannelsVerified, "registry") ||
			!slices.Contains(sc.HoneyTokenChannelsVerified, "modbus") ||
			!slices.Contains(sc.MITRETechniquesCovered, "T1213") ||
			!slices.Contains(sc.MITRETechniquesCovered, "T1592") ||
			!slices.Contains(sc.MITRETechniquesCovered, "T1595") {
			t.Fatalf("%v scorecard missing v8.1.0 channels/MITRE (channels=%d mitre=%d): channels=%v mitre=%v",
				args, len(sc.HoneyTokenChannelsVerified), len(sc.MITRETechniquesCovered), sc.HoneyTokenChannelsVerified, sc.MITRETechniquesCovered)
		}
		foundDataExfil := false
		foundCloudPivot := false
		foundStealthAI := false
		for _, ar := range sc.Archetypes {
			switch ar.Name {
			case "cloud_pivot":
				foundCloudPivot = true
				if !ar.Passed || !slices.Contains(ar.ChannelsVerified, "registry") {
					t.Fatalf("%v unexpected cloud_pivot archetype: %+v", args, ar)
				}
			case "data_exfil":
				foundDataExfil = true
				if !ar.Passed || ar.CrossProtocolChecks != 15 || ar.CrossProtocolAttributed != 15 ||
					!slices.Contains(ar.ChannelsVerified, "grpc") || !slices.Contains(ar.ChannelsVerified, "mqtt") || !slices.Contains(ar.ChannelsVerified, "socks5") || !slices.Contains(ar.ChannelsVerified, "mongodb") || !slices.Contains(ar.ChannelsVerified, "kafka") || !slices.Contains(ar.ChannelsVerified, "nats") || !slices.Contains(ar.ChannelsVerified, "modbus") ||
					slices.Contains(ar.MITRETechniques, "T1530") || slices.Contains(ar.MITRETechniques, "T1021.004") {
					t.Fatalf("%v unexpected data_exfil archetype: %+v", args, ar)
				}
			case "stealth_ai_agent":
				foundStealthAI = true
				if !ar.Passed || !slices.Contains(ar.ChannelsVerified, "agent_trap") {
					t.Fatalf("%v unexpected stealth_ai_agent archetype: %+v", args, ar)
				}
			}
		}
		if !foundDataExfil || !foundCloudPivot || !foundStealthAI {
			t.Fatalf("%v missing required archetypes: data_exfil=%t cloud_pivot=%t stealth_ai_agent=%t", args, foundDataExfil, foundCloudPivot, foundStealthAI)
		}
	}

	// 3. Markdown format + -gauntlet-out atomic 0644 file write + custom -gauntlet-seed.
	mdPath := filepath.Join(dir, "gauntlet-scorecard.md")
	out.Reset()
	errOut.Reset()
	if code := run(context.Background(), []string{
		"-gauntlet",
		"-gauntlet-format", "markdown",
		"-gauntlet-out", mdPath,
		"-gauntlet-seed", "777",
	}, &out, &errOut); code != 0 {
		t.Fatalf("-gauntlet markdown exit=%d stderr=%s", code, errOut.String())
	}
	fi, err := os.Lstat(mdPath)
	if err != nil {
		t.Fatalf("stat -gauntlet-out: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0644 {
		t.Fatalf("-gauntlet-out mode=%o, want 0644", fi.Mode().Perm())
	}
	rawMD, err := os.ReadFile(mdPath)
	if err != nil {
		t.Fatalf("read -gauntlet-out: %v", err)
	}
	if string(rawMD) != out.String() {
		t.Fatal("-gauntlet-out file contents do not match stdout")
	}
	for _, want := range []string{"# Ouroboros Autonomous Adversary Gauntlet Scorecard", "`v8.1.0`", "`777`", "`A+`", "15/15", "mqtt", "agent_trap", "socks5", "mongodb", "kafka", "nats", "registry", "modbus"} {
		if !strings.Contains(string(rawMD), want) {
			t.Fatalf("markdown scorecard missing %q:\n%s", want, string(rawMD))
		}
	}

	// 4. -gauntlet-out rejects symlink target without modifying victim file.
	if runtime.GOOS != "windows" {
		victim := filepath.Join(dir, "victim.md")
		if err := os.WriteFile(victim, []byte("untouched"), 0644); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(dir, "gauntlet-link.md")
		if err := os.Symlink(victim, linkPath); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errOut.Reset()
		if code := run(context.Background(), []string{"-gauntlet", "-gauntlet-out", linkPath}, &out, &errOut); code != 1 {
			t.Fatalf("expected exit 1 for symlink -gauntlet-out, got %d", code)
		}
		if got, _ := os.ReadFile(victim); string(got) != "untouched" {
			t.Fatalf("symlink victim was modified: %q", string(got))
		}
	}

	// 5. Conflict & invalid flag validation exit code 1.
	badCases := [][]string{
		{"-gauntlet", "-target", "http://127.0.0.1:8080"},
		{"-gauntlet", "-gauntlet-format", "yaml"},
		{"-gauntlet-format", "xml"},
	}
	for _, tc := range badCases {
		out.Reset()
		errOut.Reset()
		if code := run(context.Background(), tc, &out, &errOut); code != 1 {
			t.Errorf("args %v: exit=%d, want 1", tc, code)
		}
	}
}

func TestSIEMAndEvidenceFlagTogglesAndVerification(t *testing.T) {
	// 1. -siem=true, -evidence=false
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-siem=true",
		"-evidence=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-siem=true -evidence=false exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep1 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep1); err != nil {
		t.Fatalf("unmarshal rep1: %v", err)
	}
	if !rep1.Passed || rep1.Version != "v8.1.0" || !rep1.SIEM || rep1.SIEMChecksPassed != 2 || rep1.Evidence || rep1.EvidenceChecksPassed != 0 {
		t.Fatalf("unexpected rep1: version=%q siem=%t(%d) evidence=%t(%d) failures=%v",
			rep1.Version, rep1.SIEM, rep1.SIEMChecksPassed, rep1.Evidence, rep1.EvidenceChecksPassed, rep1.Failures)
	}

	// 2. -siem=false, -evidence=true
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-siem=false",
		"-evidence=true",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-siem=false -evidence=true exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep2 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep2); err != nil {
		t.Fatalf("unmarshal rep2: %v", err)
	}
	if !rep2.Passed || rep2.Version != "v8.1.0" || rep2.SIEM || rep2.SIEMChecksPassed != 0 || !rep2.Evidence || rep2.EvidenceChecksPassed != 2 {
		t.Fatalf("unexpected rep2: version=%q siem=%t(%d) evidence=%t(%d) failures=%v",
			rep2.Version, rep2.SIEM, rep2.SIEMChecksPassed, rep2.Evidence, rep2.EvidenceChecksPassed, rep2.Failures)
	}

	// 3. Single-worker mode (-workers 1) proves neither -siem nor -evidence assumes workers >= 2.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "1",
		"-depth", "6",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=true",
		"-evidence=true",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
		"-json",
	}, &out, &errOut)
	if code != 1 {
		t.Fatalf("expected exit 1 for workers=1 due to missing multi_worker_correlation, got %d", code)
	}
	var repSingle SimReport
	if err := json.Unmarshal(out.Bytes(), &repSingle); err != nil {
		t.Fatalf("unmarshal repSingle: %v", err)
	}
	if repSingle.SIEMChecksPassed != 2 || repSingle.EvidenceChecksPassed != 2 {
		t.Fatalf("expected siem=2/2 and evidence=2/2 even with workers=1, got siem=%d evidence=%d failures=%v",
			repSingle.SIEMChecksPassed, repSingle.EvidenceChecksPassed, repSingle.Failures)
	}
	for _, f := range repSingle.Failures {
		if strings.Contains(f, "siem") || strings.Contains(f, "evidence") {
			t.Fatalf("unexpected siem/evidence failure under workers=1: %q (all=%v)", f, repSingle.Failures)
		}
	}

	// 4. Isolated 16-campaign concurrent verification with -siem=true and -evidence=true.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "16",
		"-workers", "2",
		"-depth", "6",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=true",
		"-evidence=true",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-siem=true -evidence=true 16-campaign exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep16 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep16); err != nil {
		t.Fatalf("unmarshal rep16: %v", err)
	}
	if !rep16.Passed || rep16.Version != "v8.1.0" || !rep16.SIEM || rep16.SIEMChecksPassed != 16 || !rep16.Evidence || rep16.EvidenceChecksPassed != 16 || rep16.CorrelationAccuracy != 1.0 || rep16.SignalRecall != 1.0 || rep16.FailedRequests != 0 {
		t.Fatalf("unexpected rep16: passed=%t siem=%t(%d) evidence=%t(%d) corr=%.4f recall=%.4f failed=%d failures=%v",
			rep16.Passed, rep16.SIEM, rep16.SIEMChecksPassed, rep16.Evidence, rep16.EvidenceChecksPassed, rep16.CorrelationAccuracy, rep16.SignalRecall, rep16.FailedRequests, rep16.Failures)
	}

	// 5. Text output includes siem=true, evidence=true, siem_checks=4/4, evidence_checks=4/4.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "4",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=true",
		"-evidence=true",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-siem=true -evidence=true text mode exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	text := out.String()
	for _, want := range []string{"Ouroboros-Sim v8.1.0 [PASS]", "siem=true", "evidence=true", "siem_checks=4/4", "evidence_checks=4/4"} {
		if !strings.Contains(text, want) {
			t.Errorf("text report missing %q:\n%s", want, text)
		}
	}

	// 6. Direct helper unit checks for SIEM event mapping, 4-format anti-injection, and Prometheus counter parsing.
	ev := engine.Event{
		Seq:           42,
		At:            time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC),
		CampaignID:    "camp-01",
		WorkerID:      "w-01",
		IP:            "198.51.100.10",
		UserAgent:     "sim-agent/1.0",
		Method:        "GET",
		Path:          "/.env",
		RouteKind:     "mqtt_probe",
		PayloadSample: "SECRET-MUST-NOT-LEAK",
		Depth:         3,
		Status:        200,
	}
	sigs := []engine.Signal{
		{Rule: engine.SignalReconLureHit, Severity: engine.SeverityLow, Summary: "lure hit"},
		{Rule: engine.SignalMultiWorkerCorrelate, Severity: engine.SeverityCritical, Summary: "multi-worker correlated", HoneyTokenID: "ht-99"},
	}
	sev := simEngineToSIEMEvent(ev, sigs, "nebula.internal")
	if sev.RecordType != "signal" || sev.Severity != "critical" || sev.Rule != engine.SignalMultiWorkerCorrelate || sev.Protocol != "mqtt" || sev.HoneyTokenID != "ht-99" {
		t.Fatalf("unexpected mapped SIEM event: %+v", sev)
	}
	if err := verifySIEMAll4Formats(sev); err != nil {
		t.Fatalf("verifySIEMAll4Formats failed: %v", err)
	}
	sampleMetrics := []byte("# TYPE ouroboros_siem_events_delivered_total counter\nouroboros_siem_events_delivered_total 123\nouroboros_evidence_bundles_exported_total 2\nouroboros_socks_probes_total 16\nouroboros_mitigation_exports_total 4\nouroboros_mongo_probes_total 16\nouroboros_autonomous_agents_detected 2\nouroboros_kafka_probes_total 16\nouroboros_sarif_exports_total 2\nouroboros_nats_probes_total 16\nouroboros_registry_probes_total 96\nouroboros_modbus_probes_total 16\nouroboros_navigator_exports_total 2\n")
	if v, ok := parsePrometheusCounter(sampleMetrics, "ouroboros_siem_events_delivered_total"); !ok || v != 123 {
		t.Fatalf("parsePrometheusCounter delivered=%d ok=%t, want 123/true", v, ok)
	}
	if v, ok := parsePrometheusCounter(sampleMetrics, "ouroboros_evidence_bundles_exported_total"); !ok || v != 2 {
		t.Fatalf("parsePrometheusCounter evidence=%d ok=%t, want 2/true", v, ok)
	}
	if v, ok := parsePrometheusCounter(sampleMetrics, "ouroboros_socks_probes_total"); !ok || v != 16 {
		t.Fatalf("parsePrometheusCounter socks=%d ok=%t, want 16/true", v, ok)
	}
	if v, ok := parsePrometheusCounter(sampleMetrics, "ouroboros_mitigation_exports_total"); !ok || v != 4 {
		t.Fatalf("parsePrometheusCounter mitigations=%d ok=%t, want 4/true", v, ok)
	}
	if v, ok := parsePrometheusCounter(sampleMetrics, "ouroboros_mongo_probes_total"); !ok || v != 16 {
		t.Fatalf("parsePrometheusCounter mongo=%d ok=%t, want 16/true", v, ok)
	}
	if v, ok := parsePrometheusCounter(sampleMetrics, "ouroboros_autonomous_agents_detected"); !ok || v != 2 {
		t.Fatalf("parsePrometheusCounter autonomous_agents=%d ok=%t, want 2/true", v, ok)
	}
	if v, ok := parsePrometheusCounter(sampleMetrics, "ouroboros_kafka_probes_total"); !ok || v != 16 {
		t.Fatalf("parsePrometheusCounter kafka=%d ok=%t, want 16/true", v, ok)
	}
	if v, ok := parsePrometheusCounter(sampleMetrics, "ouroboros_sarif_exports_total"); !ok || v != 2 {
		t.Fatalf("parsePrometheusCounter sarif=%d ok=%t, want 2/true", v, ok)
	}
	if v, ok := parsePrometheusCounter(sampleMetrics, "ouroboros_nats_probes_total"); !ok || v != 16 {
		t.Fatalf("parsePrometheusCounter nats=%d ok=%t, want 16/true", v, ok)
	}
	if v, ok := parsePrometheusCounter(sampleMetrics, "ouroboros_registry_probes_total"); !ok || v != 96 {
		t.Fatalf("parsePrometheusCounter registry=%d ok=%t, want 96/true", v, ok)
	}
	if v, ok := parsePrometheusCounter(sampleMetrics, "ouroboros_modbus_probes_total"); !ok || v != 16 {
		t.Fatalf("parsePrometheusCounter modbus=%d ok=%t, want 16/true", v, ok)
	}
	if v, ok := parsePrometheusCounter(sampleMetrics, "ouroboros_navigator_exports_total"); !ok || v != 2 {
		t.Fatalf("parsePrometheusCounter navigator=%d ok=%t, want 2/true", v, ok)
	}
	if _, ok := parsePrometheusCounter(sampleMetrics, "ouroboros_missing_metric"); ok {
		t.Fatal("expected missing metric to return ok=false")
	}

	// 7. Goroutine leak check: after a full SIEM+Evidence run completes, LIFO defers must leave zero leaked goroutines.
	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	beforeG := runtime.NumGoroutine()
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=true",
		"-evidence=true",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("goroutine leak check run exit=%d stderr=%s", code, errOut.String())
	}
	leaked := true
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= beforeG+2 {
			leaked = false
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if leaked {
		t.Fatalf("potential goroutine leak after SIEM+Evidence shutdown: before=%d after=%d", beforeG, runtime.NumGoroutine())
	}
}

func TestSOCKSAndMitigationsFlagTogglesAndVerification(t *testing.T) {
	// 1. -socks=true, -mitigations=false
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-socks=true",
		"-mitigations=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-socks=true -mitigations=false exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep1 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep1); err != nil {
		t.Fatalf("unmarshal rep1: %v", err)
	}
	if !rep1.Passed || rep1.Version != "v8.1.0" || !rep1.SOCKS || rep1.SOCKSChecksPassed != 2 || rep1.Mitigations || rep1.MitigationChecksPassed != 0 {
		t.Fatalf("unexpected rep1: version=%q socks=%t(%d) mitigations=%t(%d) failures=%v",
			rep1.Version, rep1.SOCKS, rep1.SOCKSChecksPassed, rep1.Mitigations, rep1.MitigationChecksPassed, rep1.Failures)
	}

	// 2. -socks=false, -mitigations=true
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-socks=false",
		"-mitigations=true",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-socks=false -mitigations=true exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep2 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep2); err != nil {
		t.Fatalf("unmarshal rep2: %v", err)
	}
	if !rep2.Passed || rep2.Version != "v8.1.0" || rep2.SOCKS || rep2.SOCKSChecksPassed != 0 || !rep2.Mitigations || rep2.MitigationChecksPassed != 2 {
		t.Fatalf("unexpected rep2: version=%q socks=%t(%d) mitigations=%t(%d) failures=%v",
			rep2.Version, rep2.SOCKS, rep2.SOCKSChecksPassed, rep2.Mitigations, rep2.MitigationChecksPassed, rep2.Failures)
	}

	// 3. Single-worker mode (-workers 1) proves -mitigations=true does NOT assume workers >= 2.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "1",
		"-depth", "6",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=true",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
		"-json",
	}, &out, &errOut)
	if code != 1 {
		t.Fatalf("expected exit 1 for workers=1 due to missing multi_worker_correlation, got %d", code)
	}
	var repSingle SimReport
	if err := json.Unmarshal(out.Bytes(), &repSingle); err != nil {
		t.Fatalf("unmarshal repSingle: %v", err)
	}
	if repSingle.MitigationChecksPassed != 2 {
		t.Fatalf("expected mitigations=2/2 even with workers=1, got %d failures=%v",
			repSingle.MitigationChecksPassed, repSingle.Failures)
	}
	for _, f := range repSingle.Failures {
		if strings.Contains(f, "mitigation") {
			t.Fatalf("unexpected mitigation failure under workers=1: %q (all=%v)", f, repSingle.Failures)
		}
	}

	// 4. Isolated 16-campaign concurrent verification with -socks=true and -mitigations=true.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "16",
		"-workers", "2",
		"-depth", "6",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=true",
		"-mitigations=true",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-socks=true -mitigations=true 16-campaign concurrency exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep16 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep16); err != nil {
		t.Fatalf("unmarshal rep16: %v", err)
	}
	if !rep16.Passed || rep16.Version != "v8.1.0" || !rep16.SOCKS || rep16.SOCKSChecksPassed != 16 || !rep16.Mitigations || rep16.MitigationChecksPassed != 16 || rep16.CorrelationAccuracy != 1.0 || rep16.SignalRecall != 1.0 || rep16.FailedRequests != 0 {
		t.Fatalf("unexpected rep16: passed=%t socks=%t(%d) mitigations=%t(%d) corr=%.4f recall=%.4f failed=%d failures=%v",
			rep16.Passed, rep16.SOCKS, rep16.SOCKSChecksPassed, rep16.Mitigations, rep16.MitigationChecksPassed, rep16.CorrelationAccuracy, rep16.SignalRecall, rep16.FailedRequests, rep16.Failures)
	}

	// 5. Text output includes socks=true, mitigations=true, socks_checks=4/4, mitigation_checks=4/4.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "4",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=true",
		"-mitigations=true",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-socks=true -mitigations=true text mode exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	text := out.String()
	for _, want := range []string{"Ouroboros-Sim v8.1.0 [PASS]", "socks=true", "mitigations=true", "socks_checks=4/4", "mitigation_checks=4/4"} {
		if !strings.Contains(text, want) {
			t.Errorf("text report missing %q:\n%s", want, text)
		}
	}

	// 6. Goroutine leak check after SOCKS5 + Mitigations run completes.
	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	beforeG := runtime.NumGoroutine()
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=true",
		"-mitigations=true",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("goroutine leak check run exit=%d stderr=%s", code, errOut.String())
	}
	leaked := true
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= beforeG+2 {
			leaked = false
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if leaked {
		t.Fatalf("potential goroutine leak after SOCKS+Mitigations shutdown: before=%d after=%d", beforeG, runtime.NumGoroutine())
	}
}

func TestSimSOCKSProbeToEngineMapping(t *testing.T) {
	claims := scene.TokenClaims{
		CampaignID: "0123456789abcdef",
		TokenID:    "ht-socks-01",
		Channel:    scene.ChannelEnv,
		Depth:      1,
	}
	in := socksdecoy.Probe{
		RemoteAddr:      "127.0.0.1:53333",
		IP:              "198.51.100.37",
		ProtocolVersion: socksdecoy.VersionSOCKS5,
		AuthMethods:     []uint8{socksdecoy.MethodNoAuth, socksdecoy.MethodUserPass},
		SelectedMethod:  socksdecoy.MethodUserPass,
		AuthAttempted:   true,
		Username:        "sim-socks-c3",
		PasswordLen:     36,
		Command:         socksdecoy.CmdConnect,
		CommandName:     "CONNECT",
		AddressType:     socksdecoy.AtypIPv4,
		TargetHost:      "169.254.169.254",
		TargetPort:      80,
		TargetClass:     socksdecoy.TargetClassIMDS,
		TunnelProtocol:  "http",
		TunnelMethod:    "GET",
		TunnelPath:      "/latest/meta-data/iam/security-credentials/",
		TunnelSnippet:   "GET /latest/meta-data/iam/security-credentials/ HTTP/1.1",
		TokenIssued:     "ht-socks-out",
		IssuedTokens: []socksdecoy.IssuedToken{
			{TokenID: "ht-socks-out", Slot: "socks5:imds", Channel: scene.ChannelSOCKS, Depth: 2},
		},
		TokenRedeemed:   true,
		TokenFormat:     scene.TokenFormatBearer,
		TokenEpochLag:   1,
		RedeemedClaims:  claims,
		RedeemedChannel: "env",
		RedeemedWorker:  "socks5-client/sim-socks-c3",
		ForgedToken:     false,
		BytesRead:       256,
		BytesWritten:    1024,
		StallMS:         10,
	}

	got := simSOCKSProbeToEngine(in)
	if got.RemoteIP != in.IP || got.ProtocolVersion != socksdecoy.VersionSOCKS5 || len(got.AuthMethods) != 2 || got.SelectedMethod != socksdecoy.MethodUserPass || !got.AuthAttempted || got.Username != in.Username || got.PasswordLen != 36 {
		t.Fatalf("identity/auth fields mismatch: %+v", got)
	}
	if got.Command != socksdecoy.CmdConnect || got.CommandName != "CONNECT" || got.AddressType != socksdecoy.AtypIPv4 || got.TargetHost != in.TargetHost || got.TargetPort != 80 || got.TargetClass != socksdecoy.TargetClassIMDS {
		t.Fatalf("request/target fields mismatch: %+v", got)
	}
	if got.TunnelProtocol != "http" || got.TunnelMethod != "GET" || got.TunnelPath != in.TunnelPath || got.TunnelSnippet != in.TunnelSnippet {
		t.Fatalf("tunnel fields mismatch: %+v", got)
	}
	if got.TokenIssued != "ht-socks-out" || len(got.IssuedTokens) != 1 || got.IssuedTokens[0].Channel != scene.ChannelSOCKS {
		t.Fatalf("issued tokens mismatch: %+v", got)
	}
	if !got.TokenRedeemed || got.TokenFormat != scene.TokenFormatBearer || got.TokenEpochLag != 1 || got.RedeemedClaims != claims || got.RedeemedChannel != "env" || got.RedeemedWorker != in.RedeemedWorker {
		t.Fatalf("redemption fields mismatch: %+v", got)
	}
	if got.BytesRead != 256 || got.BytesWritten != 1024 || got.StallMS != 10 {
		t.Fatalf("counters mismatch: %+v", got)
	}

	fallback := simSOCKSProbeToEngine(socksdecoy.Probe{RemoteAddr: "203.0.113.37:1080"})
	if fallback.RemoteIP != "203.0.113.37:1080" {
		t.Fatalf("expected RemoteAddr fallback when IP is empty, got %q", fallback.RemoteIP)
	}

	if proto := simProtocolFromEvent(engine.Event{RouteKind: "socks_decoy"}); proto != "socks5" {
		t.Fatalf("simProtocolFromEvent(socks_decoy)=%q, want socks5", proto)
	}
	if !checkBalancedBraces([]byte("server { location / { return 200; } }")) || checkBalancedBraces([]byte("server { } }")) {
		t.Fatal("checkBalancedBraces returned unexpected result")
	}
}

func TestMongoAndProfilesFlagTogglesAndVerification(t *testing.T) {
	// 1. -mongo=true, -profiles=false
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-mongo=true",
		"-profiles=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-mongo=true -profiles=false exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep1 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep1); err != nil {
		t.Fatalf("unmarshal rep1: %v", err)
	}
	if !rep1.Passed || rep1.Version != "v8.1.0" || !rep1.Mongo || rep1.MongoChecksPassed != 2 || rep1.Profiles || rep1.ProfileChecksPassed != 0 {
		t.Fatalf("unexpected rep1: version=%q mongo=%t(%d) profiles=%t(%d) failures=%v",
			rep1.Version, rep1.Mongo, rep1.MongoChecksPassed, rep1.Profiles, rep1.ProfileChecksPassed, rep1.Failures)
	}

	// 2. -mongo=false, -profiles=true
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-mongo=false",
		"-profiles=true",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-mongo=false -profiles=true exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep2 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep2); err != nil {
		t.Fatalf("unmarshal rep2: %v", err)
	}
	if !rep2.Passed || rep2.Version != "v8.1.0" || rep2.Mongo || rep2.MongoChecksPassed != 0 || !rep2.Profiles || rep2.ProfileChecksPassed != 2 {
		t.Fatalf("unexpected rep2: version=%q mongo=%t(%d) profiles=%t(%d) failures=%v",
			rep2.Version, rep2.Mongo, rep2.MongoChecksPassed, rep2.Profiles, rep2.ProfileChecksPassed, rep2.Failures)
	}

	// 3. Single-worker mode (-workers 1) with AI/MCP deep loop proves -profiles=true does NOT assume workers >= 2.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "1",
		"-depth", "6",
		"-max-depth", "4",
		"-mcp=true",
		"-graphql=true",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=true",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=true",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=true",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
		"-json",
	}, &out, &errOut)
	if code != 1 {
		t.Fatalf("expected exit 1 for workers=1 due to missing multi_worker_correlation, got %d", code)
	}
	var repSingle SimReport
	if err := json.Unmarshal(out.Bytes(), &repSingle); err != nil {
		t.Fatalf("unmarshal repSingle: %v", err)
	}
	if repSingle.ProfileChecksPassed != 2 {
		t.Fatalf("expected profiles=2/2 even with workers=1, got %d failures=%v",
			repSingle.ProfileChecksPassed, repSingle.Failures)
	}
	for _, f := range repSingle.Failures {
		if strings.Contains(f, "profile") || strings.Contains(f, "autonomous") {
			t.Fatalf("unexpected profiles failure under workers=1: %q (all=%v)", f, repSingle.Failures)
		}
	}

	// 4. Isolated 16-campaign concurrent verification with -mongo=true and -profiles=true.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "16",
		"-workers", "2",
		"-depth", "6",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=true",
		"-profiles=true",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-mongo=true -profiles=true 16-campaign concurrency exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep16 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep16); err != nil {
		t.Fatalf("unmarshal rep16: %v", err)
	}
	if !rep16.Passed || rep16.Version != "v8.1.0" || !rep16.Mongo || rep16.MongoChecksPassed != 16 || !rep16.Profiles || rep16.ProfileChecksPassed != 16 || rep16.CorrelationAccuracy != 1.0 || rep16.SignalRecall != 1.0 || rep16.FailedRequests != 0 {
		t.Fatalf("unexpected rep16: passed=%t mongo=%t(%d) profiles=%t(%d) corr=%.4f recall=%.4f failed=%d failures=%v",
			rep16.Passed, rep16.Mongo, rep16.MongoChecksPassed, rep16.Profiles, rep16.ProfileChecksPassed, rep16.CorrelationAccuracy, rep16.SignalRecall, rep16.FailedRequests, rep16.Failures)
	}

	// 5. Text output includes mongo=true, profiles=true, mongo_checks=4/4, profile_checks=4/4.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "4",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=true",
		"-profiles=true",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-mongo=true -profiles=true text mode exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	text := out.String()
	for _, want := range []string{"Ouroboros-Sim v8.1.0 [PASS]", "mongo=true", "profiles=true", "mongo_checks=4/4", "profile_checks=4/4"} {
		if !strings.Contains(text, want) {
			t.Errorf("text report missing %q:\n%s", want, text)
		}
	}

	// 6. Goroutine leak check after MongoDB + Agent Profiles run completes.
	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	beforeG := runtime.NumGoroutine()
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=true",
		"-profiles=true",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("goroutine leak check run exit=%d stderr=%s", code, errOut.String())
	}
	leaked := true
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= beforeG+2 {
			leaked = false
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if leaked {
		t.Fatalf("potential goroutine leak after Mongo+Profiles shutdown: before=%d after=%d", beforeG, runtime.NumGoroutine())
	}
}

func TestSimMongoProbeToEngineMapping(t *testing.T) {
	claims := scene.TokenClaims{
		CampaignID: "0123456789abcdef",
		TokenID:    "ht-mongo-01",
		Channel:    scene.ChannelEnv,
		Depth:      1,
	}
	in := mongodecoy.Probe{
		RemoteAddr:     "127.0.0.1:54444",
		IP:             "198.51.100.38",
		WireOp:         "OP_MSG",
		ClientApp:      "sim-mongo-c4",
		DriverName:     "ouroboros-sim",
		AuthMechanism:  "PLAIN",
		Username:       "sim-mongo-c4",
		AuthAttempted:  true,
		AuthPayloadLen: 48,
		WriteAttempted: true,
		Commands:       []string{"hello", "saslStart", "listDatabases", "find"},
		CommandCount:   4,
		Databases:      []string{"admin", "nebula_prod"},
		Collections:    []string{"service_tokens"},
		TokenIssued:    "ht-mongo-out",
		IssuedTokens: []mongodecoy.IssuedToken{
			{TokenID: "ht-mongo-out", Slot: "mongo:service_token", Channel: scene.ChannelMongo, Depth: 2},
		},
		TokenRedeemed:   true,
		TokenFormat:     scene.TokenFormatBearer,
		TokenEpochLag:   1,
		RedeemedClaims:  claims,
		RedeemedChannel: "env",
		RedeemedWorker:  "mongo-client/sim-mongo-c4",
		ForgedToken:     false,
		BytesRead:       320,
		BytesWritten:    1408,
		StallMS:         11,
	}

	got := simMongoProbeToEngine(in)
	if got.RemoteIP != in.IP || got.WireOp != "OP_MSG" || got.ClientApp != in.ClientApp || got.DriverName != in.DriverName || got.AuthMechanism != "PLAIN" || got.Username != in.Username {
		t.Fatalf("identity/auth fields mismatch: %+v", got)
	}
	if !got.AuthAttempted || got.AuthPayloadLen != 48 || !got.WriteAttempted || got.CommandCount != 4 || len(got.Commands) != 4 || len(got.Databases) != 2 || len(got.Collections) != 1 {
		t.Fatalf("command/activity fields mismatch: %+v", got)
	}
	if got.TokenIssued != "ht-mongo-out" || len(got.IssuedTokens) != 1 || got.IssuedTokens[0].Channel != scene.ChannelMongo {
		t.Fatalf("issued tokens mismatch: %+v", got)
	}
	if !got.TokenRedeemed || got.TokenFormat != scene.TokenFormatBearer || got.TokenEpochLag != 1 || got.RedeemedClaims != claims || got.RedeemedChannel != "env" || got.RedeemedWorker != in.RedeemedWorker {
		t.Fatalf("redemption fields mismatch: %+v", got)
	}
	if got.BytesRead != 320 || got.BytesWritten != 1408 || got.StallMS != 11 {
		t.Fatalf("counters mismatch: %+v", got)
	}

	fallback := simMongoProbeToEngine(mongodecoy.Probe{RemoteAddr: "203.0.113.38:27017"})
	if fallback.RemoteIP != "203.0.113.38:27017" {
		t.Fatalf("expected RemoteAddr fallback when IP is empty, got %q", fallback.RemoteIP)
	}

	if proto := simProtocolFromEvent(engine.Event{RouteKind: "mongo_decoy"}); proto != "mongodb" {
		t.Fatalf("simProtocolFromEvent(mongo_decoy)=%q, want mongodb", proto)
	}
}

func TestKafkaAndSARIFFlagTogglesAndVerification(t *testing.T) {
	// 1. -kafka=true, -sarif=false
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-kafka=true",
		"-sarif=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-kafka=true -sarif=false exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep1 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep1); err != nil {
		t.Fatalf("unmarshal rep1: %v", err)
	}
	if !rep1.Passed || rep1.Version != "v8.1.0" || !rep1.Kafka || rep1.KafkaChecksPassed != 2 || rep1.SARIF || rep1.SARIFChecksPassed != 0 {
		t.Fatalf("unexpected rep1: version=%q kafka=%t(%d) sarif=%t(%d) failures=%v",
			rep1.Version, rep1.Kafka, rep1.KafkaChecksPassed, rep1.SARIF, rep1.SARIFChecksPassed, rep1.Failures)
	}

	// 2. -kafka=false, -sarif=true
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-kafka=false",
		"-sarif=true",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-kafka=false -sarif=true exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep2 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep2); err != nil {
		t.Fatalf("unmarshal rep2: %v", err)
	}
	if !rep2.Passed || rep2.Version != "v8.1.0" || rep2.Kafka || rep2.KafkaChecksPassed != 0 || !rep2.SARIF || rep2.SARIFChecksPassed != 2 {
		t.Fatalf("unexpected rep2: version=%q kafka=%t(%d) sarif=%t(%d) failures=%v",
			rep2.Version, rep2.Kafka, rep2.KafkaChecksPassed, rep2.SARIF, rep2.SARIFChecksPassed, rep2.Failures)
	}

	// 3. Single-worker mode (-workers 1) proves -sarif=true strictly does NOT assume workers >= 2.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "1",
		"-depth", "6",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=true",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
		"-json",
	}, &out, &errOut)
	if code != 1 {
		t.Fatalf("expected exit 1 for workers=1 due to missing multi_worker_correlation, got %d", code)
	}
	var repSingle SimReport
	if err := json.Unmarshal(out.Bytes(), &repSingle); err != nil {
		t.Fatalf("unmarshal repSingle: %v", err)
	}
	if repSingle.SARIFChecksPassed != 2 {
		t.Fatalf("expected sarif=2/2 even with workers=1, got %d failures=%v",
			repSingle.SARIFChecksPassed, repSingle.Failures)
	}
	for _, f := range repSingle.Failures {
		if strings.Contains(f, "sarif") {
			t.Fatalf("unexpected sarif failure under workers=1: %q (all=%v)", f, repSingle.Failures)
		}
	}

	// 4. Isolated 16-campaign concurrent verification with -kafka=true and -sarif=true.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "16",
		"-workers", "2",
		"-depth", "6",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=true",
		"-sarif=true",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-kafka=true -sarif=true 16-campaign concurrency exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep16 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep16); err != nil {
		t.Fatalf("unmarshal rep16: %v", err)
	}
	if !rep16.Passed || rep16.Version != "v8.1.0" || !rep16.Kafka || rep16.KafkaChecksPassed != 16 || !rep16.SARIF || rep16.SARIFChecksPassed != 16 || rep16.CorrelationAccuracy != 1.0 || rep16.SignalRecall != 1.0 || rep16.FailedRequests != 0 {
		t.Fatalf("unexpected rep16: passed=%t kafka=%t(%d) sarif=%t(%d) corr=%.4f recall=%.4f failed=%d failures=%v",
			rep16.Passed, rep16.Kafka, rep16.KafkaChecksPassed, rep16.SARIF, rep16.SARIFChecksPassed, rep16.CorrelationAccuracy, rep16.SignalRecall, rep16.FailedRequests, rep16.Failures)
	}

	// 5. Text output includes kafka=true, sarif=true, kafka_checks=4/4, sarif_checks=4/4.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "4",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=true",
		"-sarif=true",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-kafka=true -sarif=true text mode exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	text := out.String()
	for _, want := range []string{"Ouroboros-Sim v8.1.0 [PASS]", "kafka=true", "sarif=true", "kafka_checks=4/4", "sarif_checks=4/4"} {
		if !strings.Contains(text, want) {
			t.Errorf("text report missing %q:\n%s", want, text)
		}
	}

	// 6. Goroutine leak check after Kafka + SARIF run completes.
	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	beforeG := runtime.NumGoroutine()
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=true",
		"-sarif=true",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("goroutine leak check run exit=%d stderr=%s", code, errOut.String())
	}
	leaked := true
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= beforeG+2 {
			leaked = false
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if leaked {
		t.Fatalf("potential goroutine leak after Kafka+SARIF shutdown: before=%d after=%d", beforeG, runtime.NumGoroutine())
	}
}

func TestSimKafkaProbeToEngineMapping(t *testing.T) {
	claims := scene.TokenClaims{
		CampaignID: "0123456789abcdef",
		TokenID:    "ht-kafka-01",
		Channel:    scene.ChannelEnv,
		Depth:      1,
	}
	in := kafkadecoy.Probe{
		RemoteAddr:     "127.0.0.1:59092",
		IP:             "198.51.100.39",
		ClientID:       "sim-kafka-c4",
		ClientSoftware: "ouroboros-sim/v8.1.0",
		AuthMechanism:  "PLAIN",
		Username:       "sim-kafka-c4",
		AuthAttempted:  true,
		AuthPayloadLen: 52,
		WriteAttempted: true,
		APIKeys:        []string{"ApiVersions", "SaslHandshake", "SaslAuthenticate", "Metadata", "Fetch"},
		RequestCount:   5,
		Topics:         []string{"nebula.auth.sessions"},
		TokenIssued:    "ht-kafka-out",
		IssuedTokens: []kafkadecoy.IssuedToken{
			{TokenID: "ht-kafka-out", Slot: "kafka:auth.sessions", Channel: scene.ChannelKafka, Depth: 2},
		},
		TokenRedeemed:   true,
		TokenFormat:     scene.TokenFormatBearer,
		TokenEpochLag:   1,
		RedeemedClaims:  claims,
		RedeemedChannel: "env",
		RedeemedWorker:  "kafka-client/sim-kafka-c4",
		ForgedToken:     false,
		BytesRead:       384,
		BytesWritten:    1792,
		StallMS:         9,
	}

	got := simKafkaProbeToEngine(in)
	if got.RemoteIP != in.IP || got.ClientID != in.ClientID || got.ClientSoftware != in.ClientSoftware || got.AuthMechanism != "PLAIN" || got.Username != in.Username {
		t.Fatalf("identity/auth fields mismatch: %+v", got)
	}
	if !got.AuthAttempted || got.AuthPayloadLen != 52 || !got.WriteAttempted || got.RequestCount != 5 || len(got.APIKeys) != 5 || len(got.Topics) != 1 {
		t.Fatalf("api/activity fields mismatch: %+v", got)
	}
	if got.TokenIssued != "ht-kafka-out" || len(got.IssuedTokens) != 1 || got.IssuedTokens[0].Channel != scene.ChannelKafka {
		t.Fatalf("issued tokens mismatch: %+v", got)
	}
	if !got.TokenRedeemed || got.TokenFormat != scene.TokenFormatBearer || got.TokenEpochLag != 1 || got.RedeemedClaims != claims || got.RedeemedChannel != "env" || got.RedeemedWorker != in.RedeemedWorker {
		t.Fatalf("redemption fields mismatch: %+v", got)
	}
	if got.BytesRead != 384 || got.BytesWritten != 1792 || got.StallMS != 9 {
		t.Fatalf("counters mismatch: %+v", got)
	}

	fallback := simKafkaProbeToEngine(kafkadecoy.Probe{RemoteAddr: "203.0.113.39:9092"})
	if fallback.RemoteIP != "203.0.113.39:9092" {
		t.Fatalf("expected RemoteAddr fallback when IP is empty, got %q", fallback.RemoteIP)
	}

	if proto := simProtocolFromEvent(engine.Event{RouteKind: "kafka_decoy"}); proto != "kafka" {
		t.Fatalf("simProtocolFromEvent(kafka_decoy)=%q, want kafka", proto)
	}
}

func TestNATSAndRegistryFlagTogglesAndVerification(t *testing.T) {
	// 1. -nats=true, -registry=false
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-nats=true",
		"-registry=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-nats=true -registry=false exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep1 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep1); err != nil {
		t.Fatalf("unmarshal rep1: %v", err)
	}
	if !rep1.Passed || rep1.Version != "v8.1.0" || !rep1.NATS || rep1.NATSChecksPassed != 2 || rep1.Registry || rep1.RegistryChecksPassed != 0 {
		t.Fatalf("unexpected rep1: version=%q nats=%t(%d) registry=%t(%d) failures=%v",
			rep1.Version, rep1.NATS, rep1.NATSChecksPassed, rep1.Registry, rep1.RegistryChecksPassed, rep1.Failures)
	}

	// 2. -nats=false, -registry=true
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-nats=false",
		"-registry=true",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-nats=false -registry=true exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep2 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep2); err != nil {
		t.Fatalf("unmarshal rep2: %v", err)
	}
	if !rep2.Passed || rep2.Version != "v8.1.0" || rep2.NATS || rep2.NATSChecksPassed != 0 || !rep2.Registry || rep2.RegistryChecksPassed != 2 {
		t.Fatalf("unexpected rep2: version=%q nats=%t(%d) registry=%t(%d) failures=%v",
			rep2.Version, rep2.NATS, rep2.NATSChecksPassed, rep2.Registry, rep2.RegistryChecksPassed, rep2.Failures)
	}

	// 3. Isolated 16-campaign concurrent verification with -nats=true and -registry=true.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "16",
		"-workers", "2",
		"-depth", "6",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=true",
		"-registry=true",
		"-modbus=false",
		"-navigator=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-nats=true -registry=true 16-campaign concurrency exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep16 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep16); err != nil {
		t.Fatalf("unmarshal rep16: %v", err)
	}
	if !rep16.Passed || rep16.Version != "v8.1.0" || !rep16.NATS || rep16.NATSChecksPassed != 16 || !rep16.Registry || rep16.RegistryChecksPassed != 16 || rep16.CorrelationAccuracy != 1.0 || rep16.SignalRecall != 1.0 || rep16.FailedRequests != 0 {
		t.Fatalf("unexpected rep16: passed=%t nats=%t(%d) registry=%t(%d) corr=%.4f recall=%.4f failed=%d failures=%v",
			rep16.Passed, rep16.NATS, rep16.NATSChecksPassed, rep16.Registry, rep16.RegistryChecksPassed, rep16.CorrelationAccuracy, rep16.SignalRecall, rep16.FailedRequests, rep16.Failures)
	}

	// 4. Text output includes nats=true, registry=true, nats_checks=4/4, registry_checks=4/4.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "4",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=true",
		"-registry=true",
		"-modbus=false",
		"-navigator=false",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-nats=true -registry=true text mode exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	text := out.String()
	for _, want := range []string{"Ouroboros-Sim v8.1.0 [PASS]", "nats=true", "registry=true", "nats_checks=4/4", "registry_checks=4/4"} {
		if !strings.Contains(text, want) {
			t.Errorf("text report missing %q:\n%s", want, text)
		}
	}

	// 5. Goroutine leak check after NATS + OCI Registry v2 run completes.
	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	beforeG := runtime.NumGoroutine()
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=true",
		"-registry=true",
		"-modbus=false",
		"-navigator=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("goroutine leak check run exit=%d stderr=%s", code, errOut.String())
	}
	leaked := true
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= beforeG+2 {
			leaked = false
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if leaked {
		t.Fatalf("potential goroutine leak after NATS+Registry shutdown: before=%d after=%d", beforeG, runtime.NumGoroutine())
	}
}

func TestSimNATSProbeToEngineMapping(t *testing.T) {
	claims := scene.TokenClaims{
		CampaignID: "0123456789abcdef",
		TokenID:    "ht-nats-01",
		Channel:    scene.ChannelEnv,
		Depth:      1,
	}
	in := natsdecoy.Probe{
		RemoteAddr:        "127.0.0.1:54222",
		IP:                "198.51.100.40",
		ClientName:        "sim-nats-c4",
		ClientLang:        "go/v8.1.0",
		Username:          "sim-nats-c4",
		AuthAttempted:     true,
		AuthPayloadLen:    64,
		WriteAttempted:    true,
		Commands:          []string{"CONNECT", "PING", "SUB", "PUB"},
		CommandCount:      4,
		Subscriptions:     []string{">"},
		PublishedSubjects: []string{"orders.nebula.probe"},
		TokenIssued:       "ht-nats-out",
		IssuedTokens: []natsdecoy.IssuedToken{
			{TokenID: "ht-nats-out", Slot: "nats:orders.nebula.settlement", Channel: scene.ChannelNATS, Depth: 2},
		},
		TokenRedeemed:   true,
		TokenFormat:     scene.TokenFormatBearer,
		TokenEpochLag:   1,
		RedeemedClaims:  claims,
		RedeemedChannel: "env",
		RedeemedWorker:  "nats-client/sim-nats-c4",
		ForgedToken:     false,
		BytesRead:       320,
		BytesWritten:    2048,
		StallMS:         8,
	}

	got := simNATSProbeToEngine(in)
	if got.RemoteIP != in.IP || got.ClientName != in.ClientName || got.ClientLang != in.ClientLang || got.Username != in.Username {
		t.Fatalf("identity fields mismatch: %+v", got)
	}
	if !got.AuthAttempted || got.AuthPayloadLen != 64 || !got.WriteAttempted || got.CommandCount != 4 || len(got.Commands) != 4 || len(got.Subscriptions) != 1 || len(got.PublishedSubjects) != 1 {
		t.Fatalf("command/activity fields mismatch: %+v", got)
	}
	if got.TokenIssued != "ht-nats-out" || len(got.IssuedTokens) != 1 || got.IssuedTokens[0].Channel != scene.ChannelNATS {
		t.Fatalf("issued tokens mismatch: %+v", got)
	}
	if !got.TokenRedeemed || got.TokenFormat != scene.TokenFormatBearer || got.TokenEpochLag != 1 || got.RedeemedClaims != claims || got.RedeemedChannel != "env" || got.RedeemedWorker != in.RedeemedWorker {
		t.Fatalf("redemption fields mismatch: %+v", got)
	}
	if got.BytesRead != 320 || got.BytesWritten != 2048 || got.StallMS != 8 {
		t.Fatalf("counters mismatch: %+v", got)
	}

	fallback := simNATSProbeToEngine(natsdecoy.Probe{RemoteAddr: "203.0.113.40:4222"})
	if fallback.RemoteIP != "203.0.113.40:4222" {
		t.Fatalf("expected RemoteAddr fallback when IP is empty, got %q", fallback.RemoteIP)
	}

	if proto := simProtocolFromEvent(engine.Event{RouteKind: "nats_decoy"}); proto != "nats" {
		t.Fatalf("simProtocolFromEvent(nats_decoy)=%q, want nats", proto)
	}
	if proto := simProtocolFromEvent(engine.Event{RouteKind: "registry_manifest"}); proto != "registry" {
		t.Fatalf("simProtocolFromEvent(registry_manifest)=%q, want registry", proto)
	}
	if proto := simProtocolFromEvent(engine.Event{RouteKind: "registry_blob_layer"}); proto != "registry" {
		t.Fatalf("simProtocolFromEvent(registry_blob_layer)=%q, want registry", proto)
	}
	if proto := simProtocolFromEvent(engine.Event{RouteKind: "container_api_registry_catalog"}); proto != "container_api" {
		t.Fatalf("simProtocolFromEvent(container_api_registry_catalog)=%q, want container_api", proto)
	}
	if proto := simProtocolFromEvent(engine.Event{RouteKind: "container_api_containers"}); proto != "container_api" {
		t.Fatalf("simProtocolFromEvent(container_api_containers)=%q, want container_api", proto)
	}
}

func TestModbusAndNavigatorFlagTogglesAndVerification(t *testing.T) {
	// 1. -modbus=true, -navigator=false
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-modbus=true",
		"-navigator=false",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-modbus=true -navigator=false exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep1 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep1); err != nil {
		t.Fatalf("unmarshal rep1: %v", err)
	}
	if !rep1.Passed || rep1.Version != "v8.1.0" || !rep1.Modbus || rep1.ModbusChecksPassed != 2 || rep1.Navigator || rep1.NavigatorChecksPassed != 0 {
		t.Fatalf("unexpected rep1: version=%q modbus=%t(%d) navigator=%t(%d) failures=%v",
			rep1.Version, rep1.Modbus, rep1.ModbusChecksPassed, rep1.Navigator, rep1.NavigatorChecksPassed, rep1.Failures)
	}

	// 2. -modbus=false, -navigator=true
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-modbus=false",
		"-navigator=true",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-modbus=false -navigator=true exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep2 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep2); err != nil {
		t.Fatalf("unmarshal rep2: %v", err)
	}
	if !rep2.Passed || rep2.Version != "v8.1.0" || rep2.Modbus || rep2.ModbusChecksPassed != 0 || !rep2.Navigator || rep2.NavigatorChecksPassed != 2 {
		t.Fatalf("unexpected rep2: version=%q modbus=%t(%d) navigator=%t(%d) failures=%v",
			rep2.Version, rep2.Modbus, rep2.ModbusChecksPassed, rep2.Navigator, rep2.NavigatorChecksPassed, rep2.Failures)
	}

	// 3. Single-worker mode (-workers 1) proves -navigator=true strictly does NOT assume workers >= 2.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "1",
		"-depth", "6",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=false",
		"-navigator=true",
		"-json",
	}, &out, &errOut)
	if code != 1 {
		t.Fatalf("expected exit 1 for workers=1 due to missing multi_worker_correlation, got %d", code)
	}
	var repSingle SimReport
	if err := json.Unmarshal(out.Bytes(), &repSingle); err != nil {
		t.Fatalf("unmarshal repSingle: %v", err)
	}
	if repSingle.NavigatorChecksPassed != 2 {
		t.Fatalf("expected navigator=2/2 even with workers=1, got %d failures=%v",
			repSingle.NavigatorChecksPassed, repSingle.Failures)
	}
	for _, f := range repSingle.Failures {
		if strings.Contains(f, "navigator") {
			t.Fatalf("unexpected navigator failure under workers=1: %q (all=%v)", f, repSingle.Failures)
		}
	}

	// 4. Isolated 16-campaign concurrent verification with -modbus=true and -navigator=true.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "16",
		"-workers", "2",
		"-depth", "6",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=true",
		"-navigator=true",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-modbus=true -navigator=true 16-campaign concurrency exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var rep16 SimReport
	if err := json.Unmarshal(out.Bytes(), &rep16); err != nil {
		t.Fatalf("unmarshal rep16: %v", err)
	}
	if !rep16.Passed || rep16.Version != "v8.1.0" || !rep16.Modbus || rep16.ModbusChecksPassed != 16 || !rep16.Navigator || rep16.NavigatorChecksPassed != 16 || rep16.CorrelationAccuracy != 1.0 || rep16.SignalRecall != 1.0 || rep16.FailedRequests != 0 {
		t.Fatalf("unexpected rep16: passed=%t modbus=%t(%d) navigator=%t(%d) corr=%.4f recall=%.4f failed=%d failures=%v",
			rep16.Passed, rep16.Modbus, rep16.ModbusChecksPassed, rep16.Navigator, rep16.NavigatorChecksPassed, rep16.CorrelationAccuracy, rep16.SignalRecall, rep16.FailedRequests, rep16.Failures)
	}

	// 5. Text output includes modbus=true, navigator=true, modbus_checks=4/4, navigator_checks=4/4.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "4",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=true",
		"-navigator=true",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("-modbus=true -navigator=true text mode exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	text := out.String()
	for _, want := range []string{"Ouroboros-Sim v8.1.0 [PASS]", "modbus=true", "navigator=true", "modbus_checks=4/4", "navigator_checks=4/4"} {
		if !strings.Contains(text, want) {
			t.Errorf("text report missing %q:\n%s", want, text)
		}
	}

	// 6. Goroutine leak check after Modbus + ATT&CK Navigator run completes.
	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	beforeG := runtime.NumGoroutine()
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{
		"-campaigns", "2",
		"-workers", "2",
		"-depth", "4",
		"-max-depth", "4",
		"-mcp=false",
		"-graphql=false",
		"-diag=false",
		"-cloud=false",
		"-redis=false",
		"-pg=false",
		"-mysql=false",
		"-ldap=false",
		"-memcached=false",
		"-dns=false",
		"-labyrinth=false",
		"-ai-gateway=false",
		"-federation=false",
		"-smtp=false",
		"-tls=false",
		"-ws=false",
		"-container=false",
		"-secrets-plane=false",
		"-amqp=false",
		"-search-decoy=false",
		"-grpc=false",
		"-mqtt=false",
		"-agent-trap=false",
		"-siem=false",
		"-evidence=false",
		"-socks=false",
		"-mitigations=false",
		"-mongo=false",
		"-profiles=false",
		"-kafka=false",
		"-sarif=false",
		"-nats=false",
		"-registry=false",
		"-modbus=true",
		"-navigator=true",
		"-json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("goroutine leak check run exit=%d stderr=%s", code, errOut.String())
	}
	leaked := true
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= beforeG+2 {
			leaked = false
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if leaked {
		t.Fatalf("potential goroutine leak after Modbus+Navigator shutdown: before=%d after=%d", beforeG, runtime.NumGoroutine())
	}
}

func TestSimModbusProbeToEngineMapping(t *testing.T) {
	claims := scene.TokenClaims{
		CampaignID: "0123456789abcdef",
		TokenID:    "ht-modbus-01",
		Channel:    scene.ChannelEnv,
		Depth:      1,
	}
	in := modbusdecoy.Probe{
		RemoteAddr:     "127.0.0.1:50502",
		IP:             "198.51.100.42",
		UnitIDs:        []uint8{1, 2},
		FunctionCodes:  []string{"READ_DEVICE_ID", "READ_HOLDING_REGISTERS", "WRITE_MULTIPLE_REGISTERS"},
		CommandCount:   11,
		ReadTargets:    []string{"hr:400+48", "coil:0+16"},
		WriteTargets:   []string{"wregs:200+24", "wreg:10=4660"},
		DeviceIDProbed: true,
		WriteAttempted: true,
		ExceptionCount: 1,
		TokenIssued:    "ht-modbus-out",
		IssuedTokens: []modbusdecoy.IssuedToken{
			{TokenID: "ht-modbus-out", Slot: "modbus:maint_token", Channel: scene.ChannelModbus, Depth: 2},
		},
		TokenRedeemed:   true,
		TokenFormat:     scene.TokenFormatBearer,
		TokenEpochLag:   1,
		RedeemedClaims:  claims,
		RedeemedChannel: "env",
		RedeemedWorker:  "modbus-client/unit-1",
		ForgedToken:     false,
		BytesRead:       256,
		BytesWritten:    1024,
		StallMS:         7,
	}

	got := simModbusProbeToEngine(in)
	if got.RemoteIP != in.IP || len(got.UnitIDs) != 2 || got.UnitIDs[0] != 1 || len(got.FunctionCodes) != 3 || got.CommandCount != 11 {
		t.Fatalf("identity/fc fields mismatch: %+v", got)
	}
	if len(got.ReadTargets) != 2 || len(got.WriteTargets) != 2 || !got.DeviceIDProbed || !got.WriteAttempted || got.ExceptionCount != 1 {
		t.Fatalf("activity/flag fields mismatch: %+v", got)
	}
	if got.TokenIssued != "ht-modbus-out" || len(got.IssuedTokens) != 1 || got.IssuedTokens[0].Channel != scene.ChannelModbus {
		t.Fatalf("issued tokens mismatch: %+v", got)
	}
	if !got.TokenRedeemed || got.TokenFormat != scene.TokenFormatBearer || got.TokenEpochLag != 1 || got.RedeemedClaims != claims || got.RedeemedChannel != "env" || got.RedeemedWorker != in.RedeemedWorker || got.ForgedToken {
		t.Fatalf("redemption fields mismatch: %+v", got)
	}
	if got.BytesRead != 256 || got.BytesWritten != 1024 || got.StallMS != 7 {
		t.Fatalf("counters mismatch: %+v", got)
	}

	// Verify defensive slice cloning.
	in.UnitIDs[0] = 99
	in.FunctionCodes[0] = "MUTATED"
	if got.UnitIDs[0] != 1 || got.FunctionCodes[0] != "READ_DEVICE_ID" {
		t.Fatalf("expected cloned slices, got mutated: %+v", got)
	}

	fallback := simModbusProbeToEngine(modbusdecoy.Probe{RemoteAddr: "203.0.113.42:502"})
	if fallback.RemoteIP != "203.0.113.42:502" {
		t.Fatalf("expected RemoteAddr fallback when IP is empty, got %q", fallback.RemoteIP)
	}

	if proto := simProtocolFromEvent(engine.Event{RouteKind: "modbus_decoy"}); proto != "modbus" {
		t.Fatalf("simProtocolFromEvent(modbus_decoy)=%q, want modbus", proto)
	}
}
