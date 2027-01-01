package doctor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/bridge"
	"github.com/chuali-zi/Ouroboros/internal/bundle"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/tlsfp"
)

const (
	testConsoleKey = "K9mP2xL7vN4qR8tW1zB5cD6fG0hJ3kM9nP2qR5sT8uV"
	testFedKey     = "F4aB9cD2eF7gH1iJ6kL0mN5oP8qR3sT7uV2wX6yZ1aB4cD8e"
)

var testFixedNow = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

const cleanScenarioJSON = `{
  "version": "meridian-v1",
  "product": "Meridian Clearing Fabric",
  "org": "Meridian Treasury Operations",
  "domain": "meridian-pay.internal",
  "server_header": "nginx/1.26.1",
  "token_prefix": "mpay",
  "cookie_name": "mpay_sess",
  "seed": 41021,
  "deep_loop_depth": 4,
  "regions": ["us-east-1", "eu-west-1"],
  "tiers": ["edge-clearing", "ledger-quorum", "treasury-root"],
  "services": [
    {
      "slug": "ledger-gw",
      "name": "Core Ledger Settlement Gateway",
      "owner": "clearing-platform",
      "port": 8443,
      "summary": "Routes ISO 20022 clearing batches and signed wire postings."
    },
    {
      "slug": "vault-hsm",
      "name": "PKCS11 HSM Signing Broker",
      "owner": "cryptography-ops",
      "port": 8200,
      "summary": "Orchestrates dual-custody HSM key wrapping and MAC sealing."
    }
  ],
  "lure_accounts": [
    {
      "username": "svc-clearing-relay",
      "role": "settlement-bot",
      "scope": "read:services read:ledgers"
    }
  ]
}`

const defaultDemoScenarioJSON = `{
  "version": "helios-v1",
  "product": "Helios Cloud Ops",
  "org": "Helios Internal Infrastructure",
  "domain": "helios-ops.internal",
  "server_header": "nginx/1.24.0",
  "token_prefix": "hlk",
  "seed": 31337,
  "deep_loop_depth": 4,
  "regions": ["us-east-1", "eu-central-1"],
  "tiers": ["staging-bridge", "vault-core", "root-federation"],
  "services": [
    {
      "slug": "iam-gateway",
      "name": "Internal IAM Federation Gateway",
      "owner": "platform-security",
      "port": 8443,
      "summary": "Issues short-lived workload tokens."
    },
    {
      "slug": "vault-broker",
      "name": "Secrets & KMS Broker",
      "owner": "infra-vault",
      "port": 8200,
      "summary": "Manages encrypted database credentials."
    }
  ],
  "lure_accounts": [
    {
      "username": "svc-deploy-bot",
      "role": "ci-deployer",
      "scope": "read:services read:nodes"
    }
  ]
}`

const testAssessmentBundleJSON = `{
  "schema": "zhuyin.assessment-bundle.v1",
  "run": {
    "sessionId": "a1b2c3d4-e5f6-4789-9012-abcdef123456",
    "runNumber": 1,
    "title": "Doctor Unit Test Assessment Fixture",
    "mode": "auto",
    "runtime": "Test Harness",
    "status": "completed",
    "completedAt": "2026-12-20T10:00:00Z",
    "targets": ["https://shop.example.test"]
  },
  "assets": [
    {
      "id": "ASSET-01",
      "name": "Example Storefront",
      "type": "web_app",
      "addressOrPath": "https://shop.example.test/",
      "technology": ["nginx/1.26.1", "Go"],
      "notes": "Public catalog frontend"
    }
  ],
  "findings": [
    {
      "id": "VULN-01",
      "title": "Reflected XSS in catalog search q parameter",
      "classification": {
        "severity": "medium",
        "confidence": "confirmed",
        "vulnType": "reflected_xss",
        "cwe": ["CWE-79"],
        "cvss": { "score": 6.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" }
      },
      "verificationGates": {
        "vulnerableComponentOrCode": true,
        "callChainReachable": "unknown",
        "dataFlowReachable": "unknown",
        "pocVerified": true,
        "sanitizerStatus": "unknown"
      },
      "affected": {
        "assetId": "ASSET-01",
        "location": "https://shop.example.test/catalog/search/4?q=<payload>"
      },
      "description": {
        "summary": "Search parameter reflected without encoding.",
        "mechanism": "Inline script interpolates q directly.",
        "preconditions": ["Public catalog route reachable"]
      },
      "observedImpact": {
        "primaryImpact": "client_side_js_execution",
        "impactSummary": "Arbitrary JavaScript execution.",
        "attackVector": "network"
      },
      "reproduction": {
        "steps": ["GET https://shop.example.test/catalog/search/4?q=test"]
      },
      "evidence": [
        { "id": "EV-01", "kind": "http_response", "summary": "Verified XSS response", "excerpt": "GET /catalog/search/4", "sourcePath": "artifacts/xss.html" }
      ],
      "completenessTier": "basic_structured"
    }
  ]
}`

func writeTestFile(tb testing.TB, dir, name string, data []byte, perm os.FileMode) string {
	tb.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, perm); err != nil {
		tb.Fatalf("write %s: %v", p, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(p, perm); err != nil {
			tb.Fatalf("chmod %s: %v", p, err)
		}
	}
	return p
}

func generateTestCertFiles(
	tb testing.TB,
	dir, prefix string,
	subject, issuer pkix.Name,
	dnsNames []string,
	notBefore, notAfter time.Time,
	keyPerm os.FileMode,
) (certPath, keyPath string) {
	tb.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatalf("generate leaf key: %v", err)
	}

	parentKey := leafKey
	var parentTmpl *x509.Certificate
	if issuer.CommonName != "" || len(issuer.Organization) > 0 || len(issuer.OrganizationalUnit) > 0 {
		caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			tb.Fatalf("generate ca key: %v", err)
		}
		parentKey = caKey
		parentTmpl = &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               issuer,
			NotBefore:             notBefore.Add(-time.Hour),
			NotAfter:              notAfter.Add(time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               subject,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
	}
	if parentTmpl == nil {
		parentTmpl = tmpl
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentTmpl, &leafKey.PublicKey, parentKey)
	if err != nil {
		tb.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		tb.Fatalf("marshal key: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certPath = writeTestFile(tb, dir, prefix+".crt", certPEM, 0o644)
	keyPath = writeTestFile(tb, dir, prefix+".key", keyPEM, keyPerm)
	return certPath, keyPath
}

func buildTestBridgeBundle(tb testing.TB, dir string, now time.Time) string {
	tb.Helper()
	raw, err := bridge.ParseAuto([]byte(testAssessmentBundleJSON))
	if err != nil {
		tb.Fatalf("bridge.ParseAuto: %v", err)
	}
	res, err := bridge.Compile(raw, bridge.CompileOptions{
		UpstreamAddr: "127.0.0.1:8080",
		OriginAddr:   "127.0.0.1:9000",
		Now:          now,
	})
	if err != nil {
		tb.Fatalf("bridge.Compile: %v", err)
	}
	bundleDir := filepath.Join(dir, "bundle")
	if _, err := bridge.WriteArtifacts(res, bundleDir); err != nil {
		tb.Fatalf("bridge.WriteArtifacts: %v", err)
	}
	return bundleDir
}

func buildMockMetricsPayload(families int) string {
	var b strings.Builder
	for i := 1; i <= families; i++ {
		name := fmt.Sprintf("ouroboros_mock_metric_%02d_total", i)
		switch i {
		case 77:
			name = "ouroboros_modbus_probes_total"
		case 78:
			name = "ouroboros_navigator_exports_total"
		}
		fmt.Fprintf(&b, "# HELP %s Synthetic doctor probe metric family %d.\n", name, i)
		fmt.Fprintf(&b, "# TYPE %s counter\n", name)
		fmt.Fprintf(&b, "%s %d\n", name, i)
	}
	return b.String()
}

type mockConsoleOpts struct {
	network         string // "tcp4" or "tcp6"
	listenAddr      string // e.g. "127.0.0.1:0" or "[::1]:0"
	key             string
	strictAuthority bool
	families        int
	metricsBody     string
	leakKeyInBody   bool
	leakKeyInHeader bool
	redirectTo      string
	useTLS          bool
	hitCount        *atomic.Int64
}

func startMockConsole(tb testing.TB, cfg mockConsoleOpts) (baseURL string, client *http.Client, cleanup func()) {
	tb.Helper()
	if cfg.network == "" {
		cfg.network = "tcp4"
	}
	if cfg.listenAddr == "" {
		cfg.listenAddr = "127.0.0.1:0"
	}
	if cfg.key == "" {
		cfg.key = testConsoleKey
	}
	if cfg.families == 0 && cfg.metricsBody == "" {
		cfg.families = DefaultExpectedMetricFamilies
	}

	ln, err := net.Listen(cfg.network, cfg.listenAddr)
	if err != nil {
		tb.Fatalf("listen %s %s: %v", cfg.network, cfg.listenAddr, err)
	}
	authority := ln.Addr().String()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.hitCount != nil {
			cfg.hitCount.Add(1)
		}
		if cfg.strictAuthority {
			if !strings.EqualFold(r.Host, authority) || r.URL.IsAbs() || r.Method == http.MethodConnect {
				http.Error(w, "invalid authority", http.StatusMisdirectedRequest)
				return
			}
		}
		if cfg.redirectTo != "" {
			http.Redirect(w, r, cfg.redirectTo, http.StatusFound)
			return
		}
		if r.URL.Path != "/control/metrics" {
			http.NotFound(w, r)
			return
		}
		wantAuth := "Bearer " + cfg.key
		gotAuth := r.Header.Get("Authorization")
		if len(gotAuth) != len(wantAuth) || subtle.ConstantTimeCompare([]byte(gotAuth), []byte(wantAuth)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="Ouroboros"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if cfg.leakKeyInHeader {
			w.Header().Set("X-Debug-Leak", cfg.key)
		}
		body := cfg.metricsBody
		if body == "" {
			body = buildMockMetricsPayload(cfg.families)
		}
		if cfg.leakKeyInBody {
			body += "# leaked " + cfg.key + "\n"
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	})

	srv := &http.Server{Handler: handler}
	scheme := "http"
	var serveLn net.Listener = ln

	if cfg.useTLS {
		scheme = "https"
		cert, err := tlsfp.GenerateEphemeralCert("127.0.0.1", nil)
		if err != nil {
			_ = ln.Close()
			tb.Fatalf("GenerateEphemeralCert: %v", err)
		}
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}
		serveLn = tls.NewListener(ln, tlsCfg)
		pool := x509.NewCertPool()
		pool.AddCert(cert.Leaf)
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
			Proxy:           nil,
		}
		client = &http.Client{Transport: tr, Timeout: 3 * time.Second}
	}

	go func() {
		_ = srv.Serve(serveLn)
	}()

	cleanup = func() {
		_ = srv.Close()
		_ = serveLn.Close()
		if client != nil {
			if tr, ok := client.Transport.(*http.Transport); ok {
				tr.CloseIdleConnections()
			}
		}
	}
	return scheme + "://" + authority, client, cleanup
}

func findCheck(t *testing.T, rep *Report, name string) Check {
	t.Helper()
	for _, c := range rep.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("check %q not found in report", name)
	return Check{}
}

func assertNoSecretLeak(t *testing.T, rep *Report, secrets ...string) {
	t.Helper()
	txt := FormatText(rep)
	js := string(FormatJSON(rep))
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		for _, c := range rep.Checks {
			if strings.Contains(c.Detail, sec) {
				t.Fatalf("secret leaked in check %q Detail", c.Name)
			}
		}
		if strings.Contains(txt, sec) {
			t.Fatalf("secret leaked in FormatText output")
		}
		if strings.Contains(js, sec) {
			t.Fatalf("secret leaked in FormatJSON output")
		}
	}
}

func TestRunAllSkippedAndContractOrder(t *testing.T) {
	rep := Run(context.Background(), Options{Now: testFixedNow})
	if rep.SchemaVersion != SchemaVersion {
		t.Fatalf("SchemaVersion = %q, want %q", rep.SchemaVersion, SchemaVersion)
	}
	if rep.Version != Version {
		t.Fatalf("Version = %q, want %q", rep.Version, Version)
	}
	if !rep.Passed {
		t.Fatalf("expected Passed=true when all checks skipped")
	}
	if rep.PassCount != 0 || rep.WarnCount != 0 || rep.FailCount != 0 {
		t.Fatalf("counts = %d/%d/%d, want 0/0/0", rep.PassCount, rep.WarnCount, rep.FailCount)
	}

	wantOrder := []string{
		"scenario_opsec",
		"console_key_perms",
		"federation_key_perms",
		"tls_cert_audit",
		"edge_policy_audit",
		"bridge_bundle_preflight",
		"live_console_probe",
	}
	if len(rep.Checks) != len(wantOrder) {
		t.Fatalf("len(Checks) = %d, want %d", len(rep.Checks), len(wantOrder))
	}
	for i, want := range wantOrder {
		c := rep.Checks[i]
		if c.Name != want {
			t.Errorf("Checks[%d].Name = %q, want %q", i, c.Name, want)
		}
		if !c.Skipped || !c.Passed || c.Severity != SeverityPass {
			t.Errorf("Checks[%d] (%s) = %+v, want skipped=true passed=true severity=pass", i, c.Name, c)
		}
	}

	// Verify JSON round-trip and FormatText stability.
	rawJSON := FormatJSON(rep)
	var decoded Report
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("unmarshal FormatJSON: %v", err)
	}
	if decoded.SchemaVersion != SchemaVersion || decoded.Version != Version || len(decoded.Checks) != 7 {
		t.Fatalf("decoded JSON mismatch: %+v", decoded)
	}
	txt := FormatText(rep)
	if !strings.Contains(txt, "PASS") || !strings.Contains(txt, "skip=7") || strings.Count(txt, "[SKIP]") != 7 {
		t.Fatalf("unexpected FormatText:\n%s", txt)
	}

	// Nil safety on Run(nil), FormatText(nil), FormatJSON(nil).
	nilCtxRep := Run(nil, Options{}) //nolint:staticcheck // intentionally testing nil context guard
	if !nilCtxRep.Passed || len(nilCtxRep.Checks) != 7 {
		t.Fatalf("Run(nil) unexpected report: %+v", nilCtxRep)
	}
	if !strings.Contains(FormatText(nil), SchemaVersion) {
		t.Fatalf("FormatText(nil) missing schema version")
	}
	if !strings.Contains(string(FormatJSON(nil)), SchemaVersion) {
		t.Fatalf("FormatJSON(nil) missing schema version")
	}
}

func TestScenarioOpSecCheck(t *testing.T) {
	dir := t.TempDir()

	// 1. Clean custom profile -> PASS.
	cleanPath := writeTestFile(t, dir, "clean.json", []byte(cleanScenarioJSON), 0o644)
	rep := Run(context.Background(), Options{ScenarioPath: cleanPath})
	c := findCheck(t, rep, "scenario_opsec")
	if c.Severity != SeverityPass || !c.Passed || c.Skipped || rep.PassCount != 1 || rep.WarnCount != 0 || rep.FailCount != 0 {
		t.Fatalf("clean scenario unexpected: check=%+v rep=%+v", c, rep)
	}

	// 2. Built-in default demo profile -> WARN (Passed=true).
	demoPath := writeTestFile(t, dir, "default.json", []byte(defaultDemoScenarioJSON), 0o644)
	rep = Run(context.Background(), Options{ScenarioPath: demoPath})
	c = findCheck(t, rep, "scenario_opsec")
	if c.Severity != SeverityWarn || !c.Passed || c.Skipped || !rep.Passed || rep.WarnCount != 1 || rep.FailCount != 0 {
		t.Fatalf("demo scenario unexpected: check=%+v rep=%+v", c, rep)
	}
	if !strings.Contains(FormatText(rep), "[WARN] scenario_opsec:") {
		t.Fatalf("FormatText missing [WARN] tag:\n%s", FormatText(rep))
	}

	// 3. Built-in demo profile tainted with hard-forbidden markers -> FAIL.
	for _, marker := range []string{"ouroboros", "OUROBOROS", "hl_sid", "hlia"} {
		tainted := strings.Replace(defaultDemoScenarioJSON, "Issues short-lived workload tokens.", "Uses "+marker+" engine.", 1)
		p := writeTestFile(t, dir, "demo-tainted-"+marker+".json", []byte(tainted), 0o644)
		rep = Run(context.Background(), Options{ScenarioPath: p})
		c = findCheck(t, rep, "scenario_opsec")
		if c.Severity != SeverityFail || c.Passed || rep.Passed || rep.FailCount != 1 {
			t.Fatalf("tainted demo (%s) should fail: check=%+v", marker, c)
		}
	}

	// 4. Custom profile leaking any of the 5 OpSec terms (including mixed case & unicode escape) -> FAIL.
	leaks := []struct {
		name    string
		payload string
	}{
		{"helios", "Helios telemetry"},
		{"hlk", "prefix hlk test"},
		{"hl_sid", "cookie HL_SID"},
		{"hlia", "token hlia"},
		{"ouroboros", "powered by Ouroboros"},
		{"unicode_escape", `\u0068elios service`},
	}
	for _, tc := range leaks {
		mut := strings.Replace(cleanScenarioJSON, "Routes ISO 20022 clearing batches and signed wire postings.", tc.payload, 1)
		p := writeTestFile(t, dir, "custom-leak-"+tc.name+".json", []byte(mut), 0o644)
		rep = Run(context.Background(), Options{ScenarioPath: p})
		c = findCheck(t, rep, "scenario_opsec")
		if c.Severity != SeverityFail || c.Passed || rep.Passed {
			t.Fatalf("custom leak (%s) should fail: check=%+v", tc.name, c)
		}
	}

	// 5. Symlink rejected -> FAIL.
	symPath := filepath.Join(dir, "clean-link.json")
	if err := os.Symlink(cleanPath, symPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	rep = Run(context.Background(), Options{ScenarioPath: symPath})
	c = findCheck(t, rep, "scenario_opsec")
	if c.Severity != SeverityFail || c.Passed || !strings.Contains(c.Detail, "symlink") {
		t.Fatalf("symlink scenario should fail: %+v", c)
	}

	// 6. Oversized > scene.MaxConfigBytes -> FAIL.
	bigPath := writeTestFile(t, dir, "big.json", make([]byte, scene.MaxConfigBytes+1), 0o644)
	rep = Run(context.Background(), Options{ScenarioPath: bigPath})
	c = findCheck(t, rep, "scenario_opsec")
	if c.Severity != SeverityFail || c.Passed {
		t.Fatalf("oversized scenario should fail: %+v", c)
	}

	// 7. Invalid JSON / compile failure -> FAIL.
	badPath := writeTestFile(t, dir, "bad.json", []byte(`{"version":"x"}`), 0o644)
	rep = Run(context.Background(), Options{ScenarioPath: badPath})
	c = findCheck(t, rep, "scenario_opsec")
	if c.Severity != SeverityFail || c.Passed {
		t.Fatalf("invalid scenario should fail: %+v", c)
	}

	// 8. Directory instead of regular file -> FAIL.
	rep = Run(context.Background(), Options{ScenarioPath: dir})
	c = findCheck(t, rep, "scenario_opsec")
	if c.Severity != SeverityFail || c.Passed {
		t.Fatalf("directory scenario should fail: %+v", c)
	}
}

func TestConsoleKeyPermsCheck(t *testing.T) {
	dir := t.TempDir()

	// 1. Valid 0600 key -> PASS & zero echo.
	goodPath := writeTestFile(t, dir, "console-0600.key", []byte(testConsoleKey+"\n"), 0o600)
	rep := Run(context.Background(), Options{ConsoleKeyFile: goodPath})
	c := findCheck(t, rep, "console_key_perms")
	if c.Severity != SeverityPass || !c.Passed || rep.PassCount != 1 {
		t.Fatalf("valid console key should pass: %+v", c)
	}
	assertNoSecretLeak(t, rep, testConsoleKey)

	// 2. Valid 0400 read-only key -> PASS.
	roPath := writeTestFile(t, dir, "console-0400.key", []byte(testConsoleKey), 0o400)
	rep = Run(context.Background(), Options{ConsoleKeyFile: roPath})
	c = findCheck(t, rep, "console_key_perms")
	if c.Severity != SeverityPass || !c.Passed {
		t.Fatalf("0400 console key should pass: %+v", c)
	}

	// 3. Permissive 0644 -> FAIL & zero echo.
	if runtime.GOOS != "windows" {
		permPath := writeTestFile(t, dir, "console-0644.key", []byte(testConsoleKey), 0o644)
		rep = Run(context.Background(), Options{ConsoleKeyFile: permPath})
		c = findCheck(t, rep, "console_key_perms")
		if c.Severity != SeverityFail || c.Passed || !strings.Contains(c.Detail, "0644") {
			t.Fatalf("0644 console key should fail: %+v", c)
		}
		assertNoSecretLeak(t, rep, testConsoleKey)
	}

	// 4. Symlink -> FAIL & zero echo.
	symPath := filepath.Join(dir, "console-link.key")
	if err := os.Symlink(goodPath, symPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	rep = Run(context.Background(), Options{ConsoleKeyFile: symPath})
	c = findCheck(t, rep, "console_key_perms")
	if c.Severity != SeverityFail || c.Passed || !strings.Contains(c.Detail, "symlink") {
		t.Fatalf("symlink console key should fail: %+v", c)
	}
	assertNoSecretLeak(t, rep, testConsoleKey)

	// 5. Too short (31B) -> FAIL & zero echo.
	shortKey := strings.Repeat("A", 31)
	shortPath := writeTestFile(t, dir, "console-short.key", []byte(shortKey), 0o600)
	rep = Run(context.Background(), Options{ConsoleKeyFile: shortPath})
	c = findCheck(t, rep, "console_key_perms")
	if c.Severity != SeverityFail || c.Passed {
		t.Fatalf("short console key should fail: %+v", c)
	}
	assertNoSecretLeak(t, rep, shortKey)

	// 6. Too long (> 128B trimmed, <= 132B raw) -> FAIL & zero echo.
	longKey := strings.Repeat("B", 129)
	longPath := writeTestFile(t, dir, "console-long.key", []byte(longKey), 0o600)
	rep = Run(context.Background(), Options{ConsoleKeyFile: longPath})
	c = findCheck(t, rep, "console_key_perms")
	if c.Severity != SeverityFail || c.Passed {
		t.Fatalf("129B console key should fail: %+v", c)
	}
	assertNoSecretLeak(t, rep, longKey)

	// 7. File exceeds 132B -> FAIL & zero echo.
	hugeKey := strings.Repeat("C", 133)
	hugePath := writeTestFile(t, dir, "console-huge.key", []byte(hugeKey), 0o600)
	rep = Run(context.Background(), Options{ConsoleKeyFile: hugePath})
	c = findCheck(t, rep, "console_key_perms")
	if c.Severity != SeverityFail || c.Passed {
		t.Fatalf("133B console key file should fail: %+v", c)
	}
	assertNoSecretLeak(t, rep, hugeKey)

	// 8. Disallowed character -> FAIL & zero echo.
	badCharsetKey := strings.Repeat("D", 32) + "+/="
	badCharPath := writeTestFile(t, dir, "console-badchar.key", []byte(badCharsetKey), 0o600)
	rep = Run(context.Background(), Options{ConsoleKeyFile: badCharPath})
	c = findCheck(t, rep, "console_key_perms")
	if c.Severity != SeverityFail || c.Passed {
		t.Fatalf("disallowed charset console key should fail: %+v", c)
	}
	assertNoSecretLeak(t, rep, badCharsetKey)
}

func TestFederationKeyPermsCheck(t *testing.T) {
	dir := t.TempDir()

	// 1. Valid 0600 federation key -> PASS & zero echo.
	goodPath := writeTestFile(t, dir, "fed-0600.key", []byte(testFedKey+"\n"), 0o600)
	rep := Run(context.Background(), Options{FedKeyFile: goodPath})
	c := findCheck(t, rep, "federation_key_perms")
	if c.Severity != SeverityPass || !c.Passed || rep.PassCount != 1 {
		t.Fatalf("valid federation key should pass: %+v", c)
	}
	assertNoSecretLeak(t, rep, testFedKey)

	// 2. Permissive 0644 -> FAIL & zero echo.
	if runtime.GOOS != "windows" {
		permPath := writeTestFile(t, dir, "fed-0644.key", []byte(testFedKey), 0o644)
		rep = Run(context.Background(), Options{FedKeyFile: permPath})
		c = findCheck(t, rep, "federation_key_perms")
		if c.Severity != SeverityFail || c.Passed {
			t.Fatalf("0644 federation key should fail: %+v", c)
		}
		assertNoSecretLeak(t, rep, testFedKey)
	}

	// 3. Symlink -> FAIL & zero echo.
	symPath := filepath.Join(dir, "fed-link.key")
	if err := os.Symlink(goodPath, symPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	rep = Run(context.Background(), Options{FedKeyFile: symPath})
	c = findCheck(t, rep, "federation_key_perms")
	if c.Severity != SeverityFail || c.Passed {
		t.Fatalf("symlink federation key should fail: %+v", c)
	}
	assertNoSecretLeak(t, rep, testFedKey)

	// 4. Short key -> FAIL & zero echo.
	shortFed := "too-short-fed-key"
	shortPath := writeTestFile(t, dir, "fed-short.key", []byte(shortFed), 0o600)
	rep = Run(context.Background(), Options{FedKeyFile: shortPath})
	c = findCheck(t, rep, "federation_key_perms")
	if c.Severity != SeverityFail || c.Passed {
		t.Fatalf("short federation key should fail: %+v", c)
	}
	assertNoSecretLeak(t, rep, shortFed)
}

func TestTLSCertAuditCheck(t *testing.T) {
	dir := t.TempDir()
	cleanSubj := pkix.Name{
		CommonName:         "edge.meridian-pay.internal",
		Organization:       []string{"Meridian Treasury Operations"},
		OrganizationalUnit: []string{"Clearing Platform"},
	}

	// 1. Valid cert > 72h remaining + clean metadata -> PASS.
	certPass, keyPass := generateTestCertFiles(t, dir, "valid", cleanSubj, pkix.Name{},
		[]string{"edge.meridian-pay.internal"}, testFixedNow.Add(-24*time.Hour), testFixedNow.Add(30*24*time.Hour), 0o600)
	rep := Run(context.Background(), Options{TLSCertFile: certPass, TLSKeyFile: keyPass, Now: testFixedNow})
	c := findCheck(t, rep, "tls_cert_audit")
	if c.Severity != SeverityPass || !c.Passed || rep.PassCount != 1 {
		t.Fatalf("valid TLS cert should pass: %+v", c)
	}

	// 2. Single-sided cert or key -> FAIL.
	rep = Run(context.Background(), Options{TLSCertFile: certPass, Now: testFixedNow})
	c = findCheck(t, rep, "tls_cert_audit")
	if c.Severity != SeverityFail || c.Passed {
		t.Fatalf("cert without key should fail: %+v", c)
	}
	rep = Run(context.Background(), Options{TLSKeyFile: keyPass, Now: testFixedNow})
	c = findCheck(t, rep, "tls_cert_audit")
	if c.Severity != SeverityFail || c.Passed {
		t.Fatalf("key without cert should fail: %+v", c)
	}

	// 3. Expiring within 72h (48h and exact 72h boundary) -> WARN (Passed=true).
	for _, rem := range []time.Duration{48 * time.Hour, DefaultCertWarnWindow} {
		cWarn, kWarn := generateTestCertFiles(t, dir, fmt.Sprintf("warn-%d", rem), cleanSubj, pkix.Name{},
			[]string{"edge.meridian-pay.internal"}, testFixedNow.Add(-time.Hour), testFixedNow.Add(rem), 0o600)
		rep = Run(context.Background(), Options{TLSCertFile: cWarn, TLSKeyFile: kWarn, Now: testFixedNow})
		c = findCheck(t, rep, "tls_cert_audit")
		if c.Severity != SeverityWarn || !c.Passed || !rep.Passed || rep.WarnCount != 1 {
			t.Fatalf("cert with remaining=%s should warn: check=%+v rep=%+v", rem, c, rep)
		}
	}

	// 4. Expired certificate (past & exact boundary now == NotAfter) -> FAIL.
	for _, offset := range []time.Duration{-time.Hour, 0} {
		cExp, kExp := generateTestCertFiles(t, dir, fmt.Sprintf("exp-%d", offset), cleanSubj, pkix.Name{},
			[]string{"edge.meridian-pay.internal"}, testFixedNow.Add(-48*time.Hour), testFixedNow.Add(offset), 0o600)
		rep = Run(context.Background(), Options{TLSCertFile: cExp, TLSKeyFile: kExp, Now: testFixedNow})
		c = findCheck(t, rep, "tls_cert_audit")
		if c.Severity != SeverityFail || c.Passed || !strings.Contains(c.Detail, "expired") {
			t.Fatalf("expired cert (offset=%s) should fail: %+v", offset, c)
		}
	}

	// 5. Not-yet-valid certificate (now < NotBefore) -> FAIL.
	cFuture, kFuture := generateTestCertFiles(t, dir, "future", cleanSubj, pkix.Name{},
		[]string{"edge.meridian-pay.internal"}, testFixedNow.Add(2*time.Hour), testFixedNow.Add(30*24*time.Hour), 0o600)
	rep = Run(context.Background(), Options{TLSCertFile: cFuture, TLSKeyFile: kFuture, Now: testFixedNow})
	c = findCheck(t, rep, "tls_cert_audit")
	if c.Severity != SeverityFail || c.Passed || !strings.Contains(c.Detail, "not yet valid") {
		t.Fatalf("future cert should fail: %+v", c)
	}

	// 6. OpSec leaks across Subject CN/O/OU, Issuer O, and DNSNames -> FAIL (even if expiring < 72h).
	leakCases := []struct {
		name    string
		subject pkix.Name
		issuer  pkix.Name
		dns     []string
	}{
		{
			name:    "subject_cn_ouroboros",
			subject: pkix.Name{CommonName: "decoy.ouroboros.internal", Organization: []string{"Clean Org"}},
			dns:     []string{"clean.example"},
		},
		{
			name:    "subject_org_helios",
			subject: pkix.Name{CommonName: "clean.example", Organization: []string{"Helios Internal"}},
			dns:     []string{"clean.example"},
		},
		{
			name:    "subject_ou_hl_sid",
			subject: pkix.Name{CommonName: "clean.example", Organization: []string{"Clean Org"}, OrganizationalUnit: []string{"HL_SID Ops"}},
			dns:     []string{"clean.example"},
		},
		{
			name:    "issuer_org_hlia",
			subject: cleanSubj,
			issuer:  pkix.Name{CommonName: "Internal Root", Organization: []string{"HLIA Trust Root"}},
			dns:     []string{"clean.example"},
		},
		{
			name:    "san_dns_hlk",
			subject: cleanSubj,
			dns:     []string{"edge.meridian-pay.internal", "vault.hlk-corp.internal"},
		},
	}
	for _, tc := range leakCases {
		cLeak, kLeak := generateTestCertFiles(t, dir, "leak-"+tc.name, tc.subject, tc.issuer,
			tc.dns, testFixedNow.Add(-time.Hour), testFixedNow.Add(24*time.Hour), 0o600)
		rep = Run(context.Background(), Options{TLSCertFile: cLeak, TLSKeyFile: kLeak, Now: testFixedNow})
		c = findCheck(t, rep, "tls_cert_audit")
		if c.Severity != SeverityFail || c.Passed || !strings.Contains(c.Detail, "OpSec") {
			t.Fatalf("OpSec leak cert (%s) should fail (not warn): %+v", tc.name, c)
		}
	}

	// 7. Key with 0644 permissions -> FAIL.
	if runtime.GOOS != "windows" {
		cPerm, kPerm := generateTestCertFiles(t, dir, "badperm", cleanSubj, pkix.Name{},
			[]string{"edge.meridian-pay.internal"}, testFixedNow.Add(-time.Hour), testFixedNow.Add(30*24*time.Hour), 0o644)
		rep = Run(context.Background(), Options{TLSCertFile: cPerm, TLSKeyFile: kPerm, Now: testFixedNow})
		c = findCheck(t, rep, "tls_cert_audit")
		if c.Severity != SeverityFail || c.Passed {
			t.Fatalf("0644 TLS key should fail: %+v", c)
		}
	}

	// 8. Symlink TLS cert -> FAIL.
	symCert := filepath.Join(dir, "sym.crt")
	if err := os.Symlink(certPass, symCert); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	rep = Run(context.Background(), Options{TLSCertFile: symCert, TLSKeyFile: keyPass, Now: testFixedNow})
	c = findCheck(t, rep, "tls_cert_audit")
	if c.Severity != SeverityFail || c.Passed {
		t.Fatalf("symlink TLS cert should fail: %+v", c)
	}
}

func TestEdgePolicyAndBridgeBundleChecks(t *testing.T) {
	dir := t.TempDir()
	bundleDir := buildTestBridgeBundle(t, dir, testFixedNow)
	planPath := filepath.Join(bundleDir, "defense-plan.json")

	// 1. Valid plan & valid bundle -> PASS.
	rep := Run(context.Background(), Options{
		PlanPath:  planPath,
		BundleDir: bundleDir,
		Now:       testFixedNow,
	})
	cEdge := findCheck(t, rep, "edge_policy_audit")
	cBridge := findCheck(t, rep, "bridge_bundle_preflight")
	if cEdge.Severity != SeverityPass || !cEdge.Passed {
		t.Fatalf("edge_policy_audit should pass: %+v", cEdge)
	}
	if cBridge.Severity != SeverityPass || !cBridge.Passed || !strings.Contains(cBridge.Detail, "8/8") {
		t.Fatalf("bridge_bundle_preflight should pass 8/8: %+v", cBridge)
	}
	if !rep.Passed || rep.PassCount != 2 || rep.FailCount != 0 {
		t.Fatalf("unexpected summary: %+v", rep)
	}

	// 2. Invalid edge policy (broken regex / malformed JSON) -> FAIL.
	badPlan := writeTestFile(t, dir, "bad-plan.json", []byte(`{"schema_version":"v1","uafg":{"findings":[{"id":"F1","disposition":"accepted","action_class":"virtual_patch","route_path":"/search","exploit_pattern":"[unclosed"}]}}`), 0o644)
	rep = Run(context.Background(), Options{PlanPath: badPlan, Now: testFixedNow})
	cEdge = findCheck(t, rep, "edge_policy_audit")
	if cEdge.Severity != SeverityFail || cEdge.Passed {
		t.Fatalf("invalid edge policy should fail: %+v", cEdge)
	}

	// 3. Tampered bridge bundle (SHA-256 mismatch) -> FAIL.
	tamperedDir := buildTestBridgeBundle(t, filepath.Join(dir, "tampered"), testFixedNow)
	nginxPath := filepath.Join(tamperedDir, "nginx-defense.conf")
	origNginx, err := os.ReadFile(nginxPath)
	if err != nil {
		t.Fatalf("read nginx-defense.conf: %v", err)
	}
	if err := os.WriteFile(nginxPath, append(origNginx, []byte("\n# tampered\n")...), 0o644); err != nil {
		t.Fatalf("tamper nginx-defense.conf: %v", err)
	}
	rep = Run(context.Background(), Options{BundleDir: tamperedDir, Now: testFixedNow})
	cBridge = findCheck(t, rep, "bridge_bundle_preflight")
	if cBridge.Severity != SeverityFail || cBridge.Passed {
		t.Fatalf("tampered bridge bundle should fail: %+v", cBridge)
	}

	// 4. Symlink bundle directory -> FAIL.
	symBundle := filepath.Join(dir, "bundle-link")
	if err := os.Symlink(bundleDir, symBundle); err != nil {
		t.Fatalf("symlink bundle: %v", err)
	}
	rep = Run(context.Background(), Options{BundleDir: symBundle, Now: testFixedNow})
	cBridge = findCheck(t, rep, "bridge_bundle_preflight")
	if cBridge.Severity != SeverityFail || cBridge.Passed {
		t.Fatalf("symlink bundle dir should fail: %+v", cBridge)
	}
}

func TestLiveConsoleProbeAndSSRFDefense(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTestFile(t, dir, "console.key", []byte(testConsoleKey+"\n"), 0o600)

	// 1. Happy path: 127.0.0.1 loopback + StrictAuthority (421) + 78 metric families (with & without trailing slash).
	if Version != "v8.1.0" || DefaultExpectedMetricFamilies != 78 {
		t.Fatalf("unexpected doctor version/families: version=%q families=%d", Version, DefaultExpectedMetricFamilies)
	}
	mockPayload := buildMockMetricsPayload(DefaultExpectedMetricFamilies)
	if !strings.Contains(mockPayload, "ouroboros_modbus_probes_total") || !strings.Contains(mockPayload, "ouroboros_navigator_exports_total") {
		t.Fatalf("mock 78-family metrics payload missing #77/#78 canonical families")
	}
	baseURL, _, stop := startMockConsole(t, mockConsoleOpts{
		strictAuthority: true,
		families:        DefaultExpectedMetricFamilies,
	})
	defer stop()

	for _, u := range []string{baseURL, baseURL + "/"} {
		rep := Run(context.Background(), Options{
			ConsoleKeyFile: keyPath,
			LiveConsoleURL: u,
		})
		c := findCheck(t, rep, "live_console_probe")
		if c.Severity != SeverityPass || !c.Passed || !strings.Contains(c.Detail, "families=78/78") || rep.PassCount != 2 || rep.FailCount != 0 {
			t.Fatalf("live console probe (%s) should pass with 78/78 families: check=%+v rep=%+v", u, c, rep)
		}
		assertNoSecretLeak(t, rep, testConsoleKey)
	}

	// 2. IPv6 loopback [::1] happy path (skip if IPv6 loopback unavailable in environment).
	if ln6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		_ = ln6.Close()
		url6, _, stop6 := startMockConsole(t, mockConsoleOpts{
			network:         "tcp6",
			listenAddr:      "[::1]:0",
			strictAuthority: true,
			families:        DefaultExpectedMetricFamilies,
		})
		defer stop6()
		rep := Run(context.Background(), Options{
			ConsoleKeyFile: keyPath,
			LiveConsoleURL: url6,
		})
		c := findCheck(t, rep, "live_console_probe")
		if c.Severity != SeverityPass || !c.Passed {
			t.Fatalf("IPv6 loopback console probe (%s) should pass: %+v", url6, c)
		}
	}

	// 3. HTTPS loopback + caller HTTPClient must not be mutated.
	tlsURL, tlsClient, stopTLS := startMockConsole(t, mockConsoleOpts{
		strictAuthority: true,
		families:        DefaultExpectedMetricFamilies,
		useTLS:          true,
	})
	defer stopTLS()
	if tlsClient.CheckRedirect != nil {
		t.Fatalf("expected nil CheckRedirect before Run")
	}
	rep := Run(context.Background(), Options{
		ConsoleKeyFile: keyPath,
		LiveConsoleURL: tlsURL,
		HTTPClient:     tlsClient,
	})
	c := findCheck(t, rep, "live_console_probe")
	if c.Severity != SeverityPass || !c.Passed {
		t.Fatalf("HTTPS loopback console probe should pass: %+v", c)
	}
	if tlsClient.CheckRedirect != nil {
		t.Fatalf("Run mutated caller HTTPClient.CheckRedirect")
	}

	// 4. Mock Console WITHOUT StrictAuthority (returns 401 instead of 421 on Host: evil.example) -> FAIL.
	noStrictURL, _, stopNoStrict := startMockConsole(t, mockConsoleOpts{
		strictAuthority: false,
		families:        DefaultExpectedMetricFamilies,
	})
	defer stopNoStrict()
	rep = Run(context.Background(), Options{
		ConsoleKeyFile: keyPath,
		LiveConsoleURL: noStrictURL,
	})
	c = findCheck(t, rep, "live_console_probe")
	if c.Severity != SeverityFail || c.Passed || !strings.Contains(c.Detail, "421") {
		t.Fatalf("console without StrictAuthority should fail expecting 421: %+v", c)
	}

	// 5. Wrong metric family count (legacy 76 instead of 78) -> FAIL.
	wrongCountURL, _, stopWrongCount := startMockConsole(t, mockConsoleOpts{
		strictAuthority: true,
		families:        76,
	})
	defer stopWrongCount()
	rep = Run(context.Background(), Options{
		ConsoleKeyFile: keyPath,
		LiveConsoleURL: wrongCountURL,
	})
	c = findCheck(t, rep, "live_console_probe")
	if c.Severity != SeverityFail || c.Passed || !strings.Contains(c.Detail, "76") || !strings.Contains(c.Detail, "78") {
		t.Fatalf("76-family console should fail when expecting 78: %+v", c)
	}

	// 6. Custom ExpectedMetricFamilies override -> PASS.
	rep = Run(context.Background(), Options{
		ConsoleKeyFile:         keyPath,
		LiveConsoleURL:         wrongCountURL,
		ExpectedMetricFamilies: 76,
	})
	c = findCheck(t, rep, "live_console_probe")
	if c.Severity != SeverityPass || !c.Passed {
		t.Fatalf("custom ExpectedMetricFamilies=76 should pass: %+v", c)
	}

	// 7. Key leak in metrics response body -> FAIL & zero echo.
	leakBodyURL, _, stopLeakBody := startMockConsole(t, mockConsoleOpts{
		strictAuthority: true,
		families:        DefaultExpectedMetricFamilies,
		leakKeyInBody:   true,
	})
	defer stopLeakBody()
	rep = Run(context.Background(), Options{
		ConsoleKeyFile: keyPath,
		LiveConsoleURL: leakBodyURL,
	})
	c = findCheck(t, rep, "live_console_probe")
	if c.Severity != SeverityFail || c.Passed || !strings.Contains(c.Detail, "leaked") {
		t.Fatalf("key leak in body should fail: %+v", c)
	}
	assertNoSecretLeak(t, rep, testConsoleKey)

	// 8. Key leak in response header -> FAIL & zero echo.
	leakHdrURL, _, stopLeakHdr := startMockConsole(t, mockConsoleOpts{
		strictAuthority: true,
		families:        DefaultExpectedMetricFamilies,
		leakKeyInHeader: true,
	})
	defer stopLeakHdr()
	rep = Run(context.Background(), Options{
		ConsoleKeyFile: keyPath,
		LiveConsoleURL: leakHdrURL,
	})
	c = findCheck(t, rep, "live_console_probe")
	if c.Severity != SeverityFail || c.Passed {
		t.Fatalf("key leak in header should fail: %+v", c)
	}
	assertNoSecretLeak(t, rep, testConsoleKey)

	// 9. Oversized metrics body (> 512 KiB) -> FAIL.
	hugeBody := buildMockMetricsPayload(DefaultExpectedMetricFamilies) + strings.Repeat("# padding\n", (maxMetricsProbeBytes/10)+100)
	hugeURL, _, stopHuge := startMockConsole(t, mockConsoleOpts{
		strictAuthority: true,
		metricsBody:     hugeBody,
	})
	defer stopHuge()
	rep = Run(context.Background(), Options{
		ConsoleKeyFile: keyPath,
		LiveConsoleURL: hugeURL,
	})
	c = findCheck(t, rep, "live_console_probe")
	if c.Severity != SeverityFail || c.Passed {
		t.Fatalf("oversized metrics response should fail: %+v", c)
	}

	// 10. HTTP redirect MUST NOT be followed -> FAIL & target receives 0 requests.
	var redirectHits atomic.Int64
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()
	redirURL, _, stopRedir := startMockConsole(t, mockConsoleOpts{
		strictAuthority: true,
		redirectTo:      redirectTarget.URL + "/stolen",
	})
	defer stopRedir()
	rep = Run(context.Background(), Options{
		ConsoleKeyFile: keyPath,
		LiveConsoleURL: redirURL,
	})
	c = findCheck(t, rep, "live_console_probe")
	if c.Severity != SeverityFail || c.Passed {
		t.Fatalf("redirecting console should fail: %+v", c)
	}
	if redirectHits.Load() != 0 {
		t.Fatalf("HTTP redirect was followed (%d hits); redirects must be disabled", redirectHits.Load())
	}

	// 11. Missing or invalid ConsoleKeyFile -> FAIL with 0 HTTP requests sent.
	var serverHits atomic.Int64
	guardedURL, _, stopGuarded := startMockConsole(t, mockConsoleOpts{
		strictAuthority: true,
		families:        DefaultExpectedMetricFamilies,
		hitCount:        &serverHits,
	})
	defer stopGuarded()
	rep = Run(context.Background(), Options{LiveConsoleURL: guardedURL})
	c = findCheck(t, rep, "live_console_probe")
	if c.Severity != SeverityFail || c.Passed || serverHits.Load() != 0 {
		t.Fatalf("missing ConsoleKeyFile should fail without dialing: check=%+v hits=%d", c, serverHits.Load())
	}
	if runtime.GOOS != "windows" {
		badKeyPath := writeTestFile(t, dir, "bad-console-0644.key", []byte(testConsoleKey), 0o644)
		rep = Run(context.Background(), Options{ConsoleKeyFile: badKeyPath, LiveConsoleURL: guardedURL})
		c = findCheck(t, rep, "live_console_probe")
		if c.Severity != SeverityFail || c.Passed || serverHits.Load() != 0 {
			t.Fatalf("insecure ConsoleKeyFile should block live probe without dialing: check=%+v hits=%d", c, serverHits.Load())
		}
	}

	// 12. SSRF & DNS Rebinding rejection matrix: ZERO transport calls allowed.
	var dialAttempts atomic.Int64
	blockingClient := &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			dialAttempts.Add(1)
			return nil, errors.New("unexpected network access for rejected URL")
		}),
	}
	rejectedURLs := []string{
		"http://localhost:8081",
		"http://LOCALHOST:8081",
		"http://127.0.0.1.nip.io:8081",
		"http://evil.example:8081",
		"http://169.254.169.254:80",
		"http://10.0.0.1:8081",
		"http://192.168.1.1:8081",
		"http://8.8.8.8:8081",
		"http://0.0.0.0:8081",
		"http://[::]:8081",
		"http://[::ffff:127.0.0.1]:8081",
		"http://[::1%25lo]:8081",
		"http://[127.0.0.1]:8081",
		"http://user:pass@127.0.0.1:8081",
		"http://127.0.0.1:8081?foo=bar",
		"http://127.0.0.1:8081/?",
		"http://127.0.0.1:8081#key=abc",
		"http://127.0.0.1:8081#",
		"http://127.0.0.1:8081/control/metrics",
		"ftp://127.0.0.1:8081",
		"file:///etc/passwd",
		"http://127.0.0.1:",
		"http://127.0.0.1:0",
		"http://127.0.0.1:65536",
		"http://0177.0.0.1:8081",
		"http://2130706433:8081",
	}
	for _, raw := range rejectedURLs {
		rep = Run(context.Background(), Options{
			ConsoleKeyFile: keyPath,
			LiveConsoleURL: raw,
			HTTPClient:     blockingClient,
		})
		c = findCheck(t, rep, "live_console_probe")
		if c.Severity != SeverityFail || c.Passed {
			t.Errorf("URL %q must be rejected by SSRF guard, got: %+v", raw, c)
		}
	}
	if dialAttempts.Load() != 0 {
		t.Fatalf("SSRF guard allowed %d transport call(s) on rejected URLs", dialAttempts.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestRunAllSevenChecksEndToEnd(t *testing.T) {
	dir := t.TempDir()
	scenarioPath := writeTestFile(t, dir, "scenario.json", []byte(cleanScenarioJSON), 0o644)
	consoleKeyPath := writeTestFile(t, dir, "console.key", []byte(testConsoleKey+"\n"), 0o600)
	fedKeyPath := writeTestFile(t, dir, "fed.key", []byte(testFedKey+"\n"), 0o600)
	certPath, keyPath := generateTestCertFiles(t, dir, "tls",
		pkix.Name{CommonName: "edge.meridian-pay.internal", Organization: []string{"Meridian Operations"}},
		pkix.Name{},
		[]string{"edge.meridian-pay.internal"},
		testFixedNow.Add(-24*time.Hour),
		testFixedNow.Add(30*24*time.Hour),
		0o600,
	)
	bundleDir := buildTestBridgeBundle(t, dir, testFixedNow)
	planPath := filepath.Join(bundleDir, "defense-plan.json")
	consoleURL, _, stop := startMockConsole(t, mockConsoleOpts{
		strictAuthority: true,
		families:        DefaultExpectedMetricFamilies,
	})
	defer stop()

	rep := Run(context.Background(), Options{
		ScenarioPath:   scenarioPath,
		ConsoleKeyFile: consoleKeyPath,
		FedKeyFile:     fedKeyPath,
		TLSCertFile:    certPath,
		TLSKeyFile:     keyPath,
		PlanPath:       planPath,
		BundleDir:      bundleDir,
		LiveConsoleURL: consoleURL,
		Now:            testFixedNow,
	})

	if !rep.Passed || rep.PassCount != 7 || rep.WarnCount != 0 || rep.FailCount != 0 {
		t.Fatalf("expected 7/7 pass, got rep=%+v\n%s", rep, FormatText(rep))
	}
	for _, c := range rep.Checks {
		if c.Skipped || !c.Passed || c.Severity != SeverityPass {
			t.Errorf("check %s unexpected: %+v", c.Name, c)
		}
	}

	rawKeyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read tls key: %v", err)
	}
	assertNoSecretLeak(t, rep, testConsoleKey, testFedKey, string(rawKeyPEM))

	// Mixed Pass + Warn (demo scenario + <72h cert) -> Report.Passed remains true.
	demoScenarioPath := writeTestFile(t, dir, "default.json", []byte(defaultDemoScenarioJSON), 0o644)
	warnCert, warnKey := generateTestCertFiles(t, dir, "warn-tls",
		pkix.Name{CommonName: "edge.meridian-pay.internal", Organization: []string{"Meridian Operations"}},
		pkix.Name{},
		[]string{"edge.meridian-pay.internal"},
		testFixedNow.Add(-time.Hour),
		testFixedNow.Add(24*time.Hour),
		0o600,
	)
	mixedRep := Run(context.Background(), Options{
		ScenarioPath:   demoScenarioPath,
		ConsoleKeyFile: consoleKeyPath,
		FedKeyFile:     fedKeyPath,
		TLSCertFile:    warnCert,
		TLSKeyFile:     warnKey,
		PlanPath:       planPath,
		BundleDir:      bundleDir,
		LiveConsoleURL: consoleURL,
		Now:            testFixedNow,
	})
	if !mixedRep.Passed || mixedRep.PassCount != 5 || mixedRep.WarnCount != 2 || mixedRep.FailCount != 0 {
		t.Fatalf("expected 5 pass / 2 warn / 0 fail, got: %+v\n%s", mixedRep, FormatText(mixedRep))
	}
	assertNoSecretLeak(t, mixedRep, testConsoleKey, testFedKey)
}

func TestRepoConfigPresetsAndDefault(t *testing.T) {
	defaultPath := filepath.Join("..", "..", "config", "default.json")
	if _, err := os.Stat(defaultPath); err != nil {
		t.Skipf("config/default.json not accessible from test cwd: %v", err)
	}
	rep := Run(context.Background(), Options{ScenarioPath: defaultPath})
	c := findCheck(t, rep, "scenario_opsec")
	if c.Severity != SeverityWarn || !c.Passed || !rep.Passed || rep.WarnCount != 1 {
		t.Fatalf("config/default.json should warn (built-in demo), got: check=%+v rep=%+v", c, rep)
	}

	presets, err := filepath.Glob(filepath.Join("..", "..", "config", "presets", "*.json"))
	if err != nil || len(presets) == 0 {
		t.Fatalf("expected config presets: err=%v count=%d", err, len(presets))
	}
	for _, p := range presets {
		rep := Run(context.Background(), Options{ScenarioPath: p})
		c := findCheck(t, rep, "scenario_opsec")
		if c.Severity != SeverityPass || !c.Passed || !rep.Passed {
			t.Errorf("preset %s should pass scenario_opsec: %+v", filepath.Base(p), c)
		}
	}
}

func TestDoctorEdgeCasesAndErrorRedaction(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTestFile(t, dir, "console.key", []byte(testConsoleKey), 0o600)

	// 1. Metrics parser edge cases: empty, invalid UTF-8, malformed HELP/TYPE, duplicates, mismatched names.
	badMetricPayloads := []struct {
		name string
		body string
	}{
		{"empty", ""},
		{"invalid_utf8", "# HELP m ok\n# TYPE m counter\n\xff\xfe\n"},
		{"malformed_help", "# HELP only_name\n# TYPE only_name counter\n"},
		{"malformed_type", "# HELP m desc\n# TYPE m\n"},
		{"dup_help", "# HELP m desc\n# HELP m desc2\n# TYPE m counter\n"},
		{"dup_type", "# HELP m desc\n# TYPE m counter\n# TYPE m gauge\n"},
		{"mismatched_names", "# HELP a desc\n# TYPE b counter\n"},
		{"help_type_count_mismatch", "# HELP a desc\n# HELP b desc\n# TYPE a counter\n"},
	}
	for _, tc := range badMetricPayloads {
		u, _, stop := startMockConsole(t, mockConsoleOpts{
			strictAuthority: true,
			metricsBody:     tc.body,
		})
		rep := Run(context.Background(), Options{
			ConsoleKeyFile:         keyPath,
			LiveConsoleURL:         u,
			ExpectedMetricFamilies: 1,
		})
		stop()
		c := findCheck(t, rep, "live_console_probe")
		if c.Severity != SeverityFail || c.Passed {
			t.Errorf("metrics payload case %q should fail, got: %+v", tc.name, c)
		}
	}

	// 2. Wrong Bearer key -> 401 -> FAIL and zero secret echo.
	wrongKeyURL, _, stopWrong := startMockConsole(t, mockConsoleOpts{
		strictAuthority: true,
		key:             strings.Repeat("Z", 43),
		families:        DefaultExpectedMetricFamilies,
	})
	defer stopWrong()
	rep := Run(context.Background(), Options{
		ConsoleKeyFile: keyPath,
		LiveConsoleURL: wrongKeyURL,
	})
	c := findCheck(t, rep, "live_console_probe")
	if c.Severity != SeverityFail || c.Passed || !strings.Contains(c.Detail, "401") {
		t.Fatalf("wrong bearer key should fail with 401: %+v", c)
	}
	assertNoSecretLeak(t, rep, testConsoleKey)
	if !strings.Contains(FormatText(rep), "[FAIL] live_console_probe:") || !strings.Contains(FormatText(rep), "FAIL") {
		t.Fatalf("FormatText missing FAIL indicators:\n%s", FormatText(rep))
	}

	// 3. Transport error containing secret must be redacted in Detail/Text/JSON.
	leakyClient := &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("dial error with secret=" + testConsoleKey)
		}),
	}
	rep = Run(context.Background(), Options{
		ConsoleKeyFile: keyPath,
		LiveConsoleURL: "http://127.0.0.1:8081",
		HTTPClient:     leakyClient,
	})
	c = findCheck(t, rep, "live_console_probe")
	if c.Severity != SeverityFail || c.Passed || !strings.Contains(c.Detail, "[REDACTED]") {
		t.Fatalf("expected redacted transport error, got: %+v", c)
	}
	assertNoSecretLeak(t, rep, testConsoleKey)

	// 4. parseLoopbackConsoleBase valid forms without explicit port and 127.x.y.z.
	for _, valid := range []struct {
		raw    string
		scheme string
		auth   string
	}{
		{"http://127.0.0.1", "http", "127.0.0.1"},
		{"http://127.12.34.56:9090/", "http", "127.12.34.56:9090"},
		{"https://[::1]", "https", "[::1]"},
		{"https://[::1]:8443/", "https", "[::1]:8443"},
	} {
		s, a, err := parseLoopbackConsoleBase(valid.raw)
		if err != nil || s != valid.scheme || a != valid.auth {
			t.Errorf("parseLoopbackConsoleBase(%q) = (%q, %q, %v), want (%q, %q, nil)",
				valid.raw, s, a, err, valid.scheme, valid.auth)
		}
	}

	// 5. TLS cert edge cases: mismatched cert/key pair, empty CN, sub-second remaining lifetime.
	c1, _ := generateTestCertFiles(t, dir, "pairA",
		pkix.Name{Organization: []string{"Meridian Operations"}}, pkix.Name{},
		[]string{"edge.meridian-pay.internal"},
		testFixedNow.Add(-time.Hour), testFixedNow.Add(time.Second), 0o600)
	_, k2 := generateTestCertFiles(t, dir, "pairB",
		pkix.Name{Organization: []string{"Meridian Operations"}}, pkix.Name{},
		[]string{"edge.meridian-pay.internal"},
		testFixedNow.Add(-time.Hour), testFixedNow.Add(30*24*time.Hour), 0o600)
	rep = Run(context.Background(), Options{TLSCertFile: c1, TLSKeyFile: k2, Now: testFixedNow})
	if c := findCheck(t, rep, "tls_cert_audit"); c.Severity != SeverityFail || c.Passed {
		t.Fatalf("mismatched cert/key should fail: %+v", c)
	}
	// Empty CN + 500ms remaining -> warn with cn=<none> and ms precision.
	rep = Run(context.Background(), Options{TLSCertFile: c1, TLSKeyFile: filepath.Join(dir, "pairA.key"), Now: testFixedNow.Add(500 * time.Millisecond)})
	if c := findCheck(t, rep, "tls_cert_audit"); c.Severity != SeverityWarn || !c.Passed || !strings.Contains(c.Detail, "cn=<none>") || !strings.Contains(c.Detail, "500ms") {
		t.Fatalf("sub-second empty-CN cert should warn: %+v", c)
	}

	// 6. Bridge bundle with broken regex inside an active defense-plan.json finding caught by injected edge.LoadPolicyBytes.
	badBundleDir := buildTestBridgeBundle(t, filepath.Join(dir, "badpolicy"), testFixedNow)
	planFile := filepath.Join(badBundleDir, "defense-plan.json")
	rawPlan, err := os.ReadFile(planFile)
	if err != nil {
		t.Fatalf("read defense-plan.json: %v", err)
	}
	var plan bridge.DefensePlan
	if err := json.Unmarshal(rawPlan, &plan); err != nil {
		t.Fatalf("unmarshal defense-plan.json: %v", err)
	}
	plan.UAFG.Findings = append(plan.UAFG.Findings, bridge.Finding{
		ID:             "BAD-REGEX-01",
		Disposition:    bridge.DispositionAccepted,
		ActionClass:    bridge.ActionVirtualPatch,
		RoutePath:      "/broken-regex",
		ExploitPattern: "[unclosed",
	})
	mutPlan, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		t.Fatalf("marshal mutated defense-plan.json: %v", err)
	}
	if err := os.WriteFile(planFile, mutPlan, 0o644); err != nil {
		t.Fatalf("write mutated defense-plan.json: %v", err)
	}
	rep = Run(context.Background(), Options{BundleDir: badBundleDir, Now: testFixedNow})
	if c := findCheck(t, rep, "bridge_bundle_preflight"); c.Severity != SeverityFail || c.Passed || !strings.Contains(c.Detail, "invalid exploit_pattern") {
		t.Fatalf("bundle with invalid edge policy regex should fail: %+v", c)
	}
}

func TestSignedBundleAuditCheck(t *testing.T) {
	dir := t.TempDir()
	const bundleSecret = "B7nM2kQ9vX4pL8wR1zC6yF3jH5sT0dG9aE2uI4oK7mN1pQ"
	const wrongSecret = "W9zX8cV7bN6mK5jH4gF3dS2aQ1wE0rT9yU8iO7pL6kJ5hG"

	bundleDir := buildTestBridgeBundle(t, dir, testFixedNow)
	planPath := filepath.Join(bundleDir, "defense-plan.json")
	planBytes, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatalf("read defense-plan.json: %v", err)
	}

	keyPath := writeTestFile(t, dir, "bundle.key", []byte(bundleSecret+"\n"), 0o600)
	wrongKeyPath := writeTestFile(t, dir, "wrong.key", []byte(wrongSecret+"\n"), 0o600)

	// 1. Default 7-check backward compatibility (empty or whitespace BundleFile & BundleKeyFile).
	repDefault := Run(context.Background(), Options{
		BundleFile:    "   ",
		BundleKeyFile: "\t",
		Now:           testFixedNow,
	})
	if len(repDefault.Checks) != 7 || !repDefault.Passed {
		t.Fatalf("expected strictly 7 checks when bundle flags blank, got len=%d rep=%+v", len(repDefault.Checks), repDefault)
	}

	// 2. Valid signed bundle with >24h TTL + embedded clean scenario -> 8th check PASS & zero key leak.
	signedMeta, signedRaw, err := bundle.Sign(planBytes, []byte(bundleSecret), bundle.SignOptions{
		Revision:      7,
		Issuer:        "meridian-release-ci",
		ScenarioBytes: []byte(cleanScenarioJSON),
		IssuedAt:      testFixedNow.Add(-time.Hour),
		TTL:           72 * time.Hour,
	})
	if err != nil {
		t.Fatalf("bundle.Sign valid: %v", err)
	}
	validBundlePath := writeTestFile(t, dir, "valid.bundle.json", signedRaw, 0o644)

	rep := Run(context.Background(), Options{
		BundleFile:    validBundlePath,
		BundleKeyFile: keyPath,
		Now:           testFixedNow,
	})
	if len(rep.Checks) != 8 {
		t.Fatalf("expected 8 checks with signed bundle configured, got %d", len(rep.Checks))
	}
	if rep.Checks[7].Name != checkSignedBundleAudit {
		t.Fatalf("8th check name = %q, want %q", rep.Checks[7].Name, checkSignedBundleAudit)
	}
	c := rep.Checks[7]
	if c.Severity != SeverityPass || !c.Passed || c.Skipped || !rep.Passed || rep.PassCount != 1 || rep.WarnCount != 0 || rep.FailCount != 0 {
		t.Fatalf("valid signed bundle should pass: check=%+v rep=%+v", c, rep)
	}
	for _, want := range []string{
		"bundle_id=" + signedMeta.BundleID,
		"revision=7",
		"key_id=" + signedMeta.KeyID,
		"issuer=meridian-release-ci",
		"scenario=verified",
	} {
		if !strings.Contains(c.Detail, want) {
			t.Errorf("signed_bundle_audit detail missing %q: %s", want, c.Detail)
		}
	}
	assertNoSecretLeak(t, rep, bundleSecret, signedMeta.SignatureHex)

	// 3. Valid signed bundle without expiry (TTL == 0) -> PASS.
	_, noExpRaw, err := bundle.Sign(planBytes, []byte(bundleSecret), bundle.SignOptions{
		Revision: 8,
		Issuer:   "meridian-release-ci",
		IssuedAt: testFixedNow.Add(-time.Minute),
	})
	if err != nil {
		t.Fatalf("bundle.Sign no-expiry: %v", err)
	}
	noExpPath := writeTestFile(t, dir, "noexp.bundle.json", noExpRaw, 0o644)
	rep = Run(context.Background(), Options{
		BundleFile:    noExpPath,
		BundleKeyFile: keyPath,
		Now:           testFixedNow,
	})
	c = findCheck(t, rep, checkSignedBundleAudit)
	if c.Severity != SeverityPass || !c.Passed || !strings.Contains(c.Detail, "expires=never") {
		t.Fatalf("no-expiry signed bundle should pass: %+v", c)
	}
	assertNoSecretLeak(t, rep, bundleSecret)

	// 4. Expiring within <24h (e.g. 12h remaining) -> WARN (Passed=true, WarnCount=1).
	_, soonRaw, err := bundle.Sign(planBytes, []byte(bundleSecret), bundle.SignOptions{
		Revision: 9,
		Issuer:   "meridian-release-ci",
		IssuedAt: testFixedNow.Add(-12 * time.Hour),
		TTL:      24 * time.Hour, // 12h remaining at testFixedNow
	})
	if err != nil {
		t.Fatalf("bundle.Sign expiring-soon: %v", err)
	}
	soonPath := writeTestFile(t, dir, "soon.bundle.json", soonRaw, 0o644)
	rep = Run(context.Background(), Options{
		BundleFile:    soonPath,
		BundleKeyFile: keyPath,
		Now:           testFixedNow,
	})
	c = findCheck(t, rep, checkSignedBundleAudit)
	if c.Severity != SeverityWarn || !c.Passed || !rep.Passed || rep.WarnCount != 1 || rep.FailCount != 0 {
		t.Fatalf("expiring-soon bundle should WARN: check=%+v rep=%+v", c, rep)
	}
	if !strings.Contains(FormatText(rep), "[WARN] signed_bundle_audit:") {
		t.Fatalf("FormatText missing [WARN] signed_bundle_audit:\n%s", FormatText(rep))
	}
	assertNoSecretLeak(t, rep, bundleSecret)

	// 5. Expired bundle -> FAIL.
	_, expRaw, err := bundle.Sign(planBytes, []byte(bundleSecret), bundle.SignOptions{
		Revision: 10,
		Issuer:   "meridian-release-ci",
		IssuedAt: testFixedNow.Add(-48 * time.Hour),
		TTL:      24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("bundle.Sign expired: %v", err)
	}
	expPath := writeTestFile(t, dir, "expired.bundle.json", expRaw, 0o644)
	rep = Run(context.Background(), Options{
		BundleFile:    expPath,
		BundleKeyFile: keyPath,
		Now:           testFixedNow,
	})
	c = findCheck(t, rep, checkSignedBundleAudit)
	if c.Severity != SeverityFail || c.Passed || rep.Passed || rep.FailCount != 1 {
		t.Fatalf("expired bundle should FAIL: check=%+v rep=%+v", c, rep)
	}
	assertNoSecretLeak(t, rep, bundleSecret)

	// 6. Tampered bundle -> FAIL.
	tampered := append([]byte(nil), signedRaw...)
	idx := strings.Index(string(tampered), "meridian-release-ci")
	if idx < 0 {
		t.Fatal("failed to locate issuer in signed bundle JSON")
	}
	tampered[idx] = 'X'
	tamperedPath := writeTestFile(t, dir, "tampered.bundle.json", tampered, 0o644)
	rep = Run(context.Background(), Options{
		BundleFile:    tamperedPath,
		BundleKeyFile: keyPath,
		Now:           testFixedNow,
	})
	c = findCheck(t, rep, checkSignedBundleAudit)
	if c.Severity != SeverityFail || c.Passed || rep.Passed {
		t.Fatalf("tampered bundle should FAIL: %+v", c)
	}
	assertNoSecretLeak(t, rep, bundleSecret)

	// 7. Wrong key -> FAIL & zero leak of either key.
	rep = Run(context.Background(), Options{
		BundleFile:    validBundlePath,
		BundleKeyFile: wrongKeyPath,
		Now:           testFixedNow,
	})
	c = findCheck(t, rep, checkSignedBundleAudit)
	if c.Severity != SeverityFail || c.Passed || rep.Passed {
		t.Fatalf("wrong key should FAIL: %+v", c)
	}
	assertNoSecretLeak(t, rep, bundleSecret, wrongSecret)

	// 8. Missing pair (only BundleFile or only BundleKeyFile) -> 8th check appended and FAIL.
	rep = Run(context.Background(), Options{BundleFile: validBundlePath, Now: testFixedNow})
	if len(rep.Checks) != 8 {
		t.Fatalf("only BundleFile should emit 8 checks, got %d", len(rep.Checks))
	}
	c = findCheck(t, rep, checkSignedBundleAudit)
	if c.Severity != SeverityFail || c.Passed || rep.Passed {
		t.Fatalf("only BundleFile should FAIL: %+v", c)
	}
	rep = Run(context.Background(), Options{BundleKeyFile: keyPath, Now: testFixedNow})
	if len(rep.Checks) != 8 {
		t.Fatalf("only BundleKeyFile should emit 8 checks, got %d", len(rep.Checks))
	}
	c = findCheck(t, rep, checkSignedBundleAudit)
	if c.Severity != SeverityFail || c.Passed || rep.Passed {
		t.Fatalf("only BundleKeyFile should FAIL: %+v", c)
	}
	assertNoSecretLeak(t, rep, bundleSecret)

	// 9. Permissive 0644 key file -> FAIL & zero key leak.
	if runtime.GOOS != "windows" {
		badPermKeyPath := writeTestFile(t, dir, "bundle-0644.key", []byte(bundleSecret+"\n"), 0o644)
		rep = Run(context.Background(), Options{
			BundleFile:    validBundlePath,
			BundleKeyFile: badPermKeyPath,
			Now:           testFixedNow,
		})
		c = findCheck(t, rep, checkSignedBundleAudit)
		if c.Severity != SeverityFail || c.Passed || rep.Passed {
			t.Fatalf("0644 bundle key file should FAIL: %+v", c)
		}
		assertNoSecretLeak(t, rep, bundleSecret)
	}

	// 10. Symlink bundle file and symlink key file -> FAIL.
	symBundle := filepath.Join(dir, "bundle-link.json")
	if err := os.Symlink(validBundlePath, symBundle); err != nil {
		t.Fatalf("symlink bundle: %v", err)
	}
	rep = Run(context.Background(), Options{
		BundleFile:    symBundle,
		BundleKeyFile: keyPath,
		Now:           testFixedNow,
	})
	if c := findCheck(t, rep, checkSignedBundleAudit); c.Severity != SeverityFail || c.Passed {
		t.Fatalf("symlink bundle file should FAIL: %+v", c)
	}
	symKey := filepath.Join(dir, "key-link.key")
	if err := os.Symlink(keyPath, symKey); err != nil {
		t.Fatalf("symlink key: %v", err)
	}
	rep = Run(context.Background(), Options{
		BundleFile:    validBundlePath,
		BundleKeyFile: symKey,
		Now:           testFixedNow,
	})
	if c := findCheck(t, rep, checkSignedBundleAudit); c.Severity != SeverityFail || c.Passed {
		t.Fatalf("symlink key file should FAIL: %+v", c)
	}
	assertNoSecretLeak(t, rep, bundleSecret)

	// 11. Valid signature over invalid edge policy payload -> FAIL.
	_, badPolRaw, err := bundle.Sign([]byte(`{"schema_version":"v1","uafg":{"findings":[{"id":"F1","disposition":"accepted","action_class":"virtual_patch","route_path":"/bad","exploit_pattern":"[unclosed"}]}}`), []byte(bundleSecret), bundle.SignOptions{
		Revision: 11,
		IssuedAt: testFixedNow.Add(-time.Minute),
	})
	if err != nil {
		t.Fatalf("bundle.Sign bad policy: %v", err)
	}
	badPolPath := writeTestFile(t, dir, "badpol.bundle.json", badPolRaw, 0o644)
	rep = Run(context.Background(), Options{
		BundleFile:    badPolPath,
		BundleKeyFile: keyPath,
		Now:           testFixedNow,
	})
	if c := findCheck(t, rep, checkSignedBundleAudit); c.Severity != SeverityFail || c.Passed || !strings.Contains(c.Detail, "invalid bundle policy payload") {
		t.Fatalf("signed bundle with invalid edge policy should FAIL: %+v", c)
	}

	// 12. Valid signature over valid edge policy + invalid embedded scenario -> FAIL.
	_, badScenRaw, err := bundle.Sign(planBytes, []byte(bundleSecret), bundle.SignOptions{
		Revision:      12,
		ScenarioBytes: []byte(`{"version":"broken"}`),
		IssuedAt:      testFixedNow.Add(-time.Minute),
	})
	if err != nil {
		t.Fatalf("bundle.Sign bad scenario: %v", err)
	}
	badScenPath := writeTestFile(t, dir, "badscen.bundle.json", badScenRaw, 0o644)
	rep = Run(context.Background(), Options{
		BundleFile:    badScenPath,
		BundleKeyFile: keyPath,
		Now:           testFixedNow,
	})
	if c := findCheck(t, rep, checkSignedBundleAudit); c.Severity != SeverityFail || c.Passed || !strings.Contains(c.Detail, "invalid bundle scenario payload") {
		t.Fatalf("signed bundle with invalid scenario should FAIL: %+v", c)
	}

	// 13. Full 8/8 PASS report end-to-end.
	scenarioPath := writeTestFile(t, dir, "scenario.json", []byte(cleanScenarioJSON), 0o644)
	consoleKeyPath := writeTestFile(t, dir, "console.key", []byte(testConsoleKey+"\n"), 0o600)
	fedKeyPath := writeTestFile(t, dir, "fed.key", []byte(testFedKey+"\n"), 0o600)
	certPath, tlsKeyPath := generateTestCertFiles(t, dir, "tls8",
		pkix.Name{CommonName: "edge.meridian-pay.internal", Organization: []string{"Meridian Operations"}},
		pkix.Name{},
		[]string{"edge.meridian-pay.internal"},
		testFixedNow.Add(-24*time.Hour),
		testFixedNow.Add(30*24*time.Hour),
		0o600,
	)
	consoleURL, _, stop := startMockConsole(t, mockConsoleOpts{
		strictAuthority: true,
		families:        DefaultExpectedMetricFamilies,
	})
	defer stop()

	rep8 := Run(context.Background(), Options{
		ScenarioPath:   scenarioPath,
		ConsoleKeyFile: consoleKeyPath,
		FedKeyFile:     fedKeyPath,
		TLSCertFile:    certPath,
		TLSKeyFile:     tlsKeyPath,
		PlanPath:       planPath,
		BundleDir:      bundleDir,
		BundleFile:     validBundlePath,
		BundleKeyFile:  keyPath,
		LiveConsoleURL: consoleURL,
		Now:            testFixedNow,
	})
	if !rep8.Passed || len(rep8.Checks) != 8 || rep8.PassCount != 8 || rep8.WarnCount != 0 || rep8.FailCount != 0 {
		t.Fatalf("expected 8/8 PASS, got rep=%+v\n%s", rep8, FormatText(rep8))
	}
	assertNoSecretLeak(t, rep8, testConsoleKey, testFedKey, bundleSecret)
}
