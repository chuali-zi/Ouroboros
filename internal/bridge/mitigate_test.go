package bridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestMitigateImportDAGAndZeroForbiddenRefs(t *testing.T) {
	src, err := os.ReadFile("mitigate.go")
	if err != nil {
		t.Fatalf("read mitigate.go: %v", err)
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "mitigate.go", src, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse mitigate.go imports: %v", err)
	}

	forbiddenImports := []string{
		"regexp",
		"os/" + "exec",
		"github.com/chuali-zi/Ouroboros/internal/console",
		"github.com/chuali-zi/Ouroboros/internal/engine",
		"github.com/chuali-zi/Ouroboros/internal/edge",
		"github.com/chuali-zi/Ouroboros/internal/bundle",
	}
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			t.Fatalf("unquote import %s: %v", imp.Path.Value, err)
		}
		for _, bad := range forbiddenImports {
			if path == bad {
				t.Fatalf("mitigate.go imports forbidden package %q", path)
			}
		}
		if strings.Contains(path, ".") && path != "github.com/chuali-zi/Ouroboros/internal/scene" {
			t.Fatalf("mitigate.go imports non-stdlib package %q", path)
		}
	}

	text := string(src)
	for _, tokenStr := range []string{"os/" + "exec", "internal/console", "internal/engine", "internal/edge", "internal/bundle"} {
		if strings.Contains(text, tokenStr) {
			t.Fatalf("mitigate.go contains forbidden reference %q", tokenStr)
		}
	}
}

func TestValidateMitigationFormat(t *testing.T) {
	validCases := map[string]string{
		"nginx":      MitigationFormatNginx,
		"NGINX":      MitigationFormatNginx,
		" envoy ":    MitigationFormatEnvoy,
		"k8s-netpol": MitigationFormatK8sNetPol,
		"K8S-NETPOL": MitigationFormatK8sNetPol,
		"modsec":     MitigationFormatModSec,
		"  ModSec  ": MitigationFormatModSec,
	}
	for in, want := range validCases {
		got, err := ValidateMitigationFormat(in)
		if err != nil || got != want {
			t.Errorf("ValidateMitigationFormat(%q) = (%q, %v), want (%q, nil)", in, got, err, want)
		}
	}

	invalidCases := []string{
		"",
		"   ",
		"iptables",
		"k8s",
		"nginx\n",
		"envoy\r",
		"modsec\x00",
		"nginx;rm",
		"waf",
	}
	for _, in := range invalidCases {
		got, err := ValidateMitigationFormat(in)
		if !errors.Is(err, ErrInvalidMitigationFormat) || got != "" {
			t.Errorf("ValidateMitigationFormat(%q) = (%q, %v), want ErrInvalidMitigationFormat", in, got, err)
		}
	}
}

func TestBuildMitigationInputFromAllThreeSourcesAndIOCs(t *testing.T) {
	fixedNow := time.Date(2026, 12, 31, 18, 0, 0, 0, time.UTC)

	// Compile a real DefensePlan from testdata with governance retiring VULN-04.
	raw, err := LoadSources(
		filepath.Join("testdata", "sample.bundle.json"),
		filepath.Join("testdata", "sample.defense-report.json"),
		"",
	)
	if err != nil {
		t.Fatalf("LoadSources: %v", err)
	}
	gov := &GovernanceDoc{
		Items: map[string]GovernanceItem{
			"VULN-04": {Status: "fixed"},
		},
	}
	compiled, err := Compile(raw, CompileOptions{
		Governance: gov,
		Now:        fixedNow,
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	// Inject explicit quarantined & retired findings into DefensePlan JSON to verify DefensePlan skips both.
	var plan DefensePlan
	if err := json.Unmarshal(compiled.DefensePlanJSON, &plan); err != nil {
		t.Fatalf("unmarshal plan: %v", err)
	}
	plan.UAFG.Findings = append(plan.UAFG.Findings,
		Finding{ID: "Q-INLINE", RoutePath: "/should-skip-quarantined", Disposition: DispositionQuarantined, ActionClass: ActionShadowDivert, Severity: "high"},
		Finding{ID: "R-INLINE", RoutePath: "/should-skip-retired", Disposition: DispositionRetired, ActionClass: ActionVirtualPatch, Severity: "high"},
	)
	planBytes, err := json.Marshal(plan)
	if err != nil {
		t.Fatalf("marshal mutated plan: %v", err)
	}

	// Ouroboros IOC v1 payload with L4 IPv4, L3 IPv6, IPv4-mapped IPv6, L1/L2 (must be skipped!), and honeytoken_id.
	iocBytes := []byte(`{
		"schema_version": "ouroboros-ioc-v1",
		"generated_at": "2026-12-31T18:00:00Z",
		"items": [
			{"type": "ipv4", "value": "198.51.100.10", "recommended_tier": "L4", "action": "contain"},
			{"type": "ipv6", "value": "2001:db8::99", "recommended_tier": "L3", "action": "shadow_divert"},
			{"type": "ipv6", "value": "::ffff:198.51.100.10", "recommended_tier": "L4", "action": "contain"},
			{"type": "ipv6", "value": "::ffff:203.0.113.7", "recommended_tier": "L3", "action": "shadow_divert"},
			{"type": "ipv4", "value": "198.51.100.200", "recommended_tier": "L1", "action": "observe"},
			{"type": "ipv4", "value": "198.51.100.201", "recommended_tier": "L2", "action": "tarpit"},
			{"type": "ipv4", "value": "0.0.0.0", "recommended_tier": "L4", "action": "contain"},
			{"type": "ipv6", "value": "fe80::1%eth0", "recommended_tier": "L4", "action": "contain"},
			{"type": "honeytoken_id", "value": "hlk_redeemed_01", "recommended_tier": "L3", "action": "shadow_divert"},
			{"type": "honeytoken_id", "value": "bad;token{inject}", "recommended_tier": "L4", "action": "contain"}
		]
	}`)

	// 1. Source 1: DefensePlan + ouroboros-ioc-v1
	inPlan, err := BuildMitigationInputFromBytes(planBytes, iocBytes, MitigationOptions{
		DecoyUpstream: "decoy.internal:8443",
		Namespace:     "sec-ops",
		Now:           fixedNow,
	})
	if err != nil {
		t.Fatalf("BuildMitigationInputFromBytes(plan): %v", err)
	}
	if inPlan.DecoyUpstream != "decoy.internal:8443" || inPlan.Namespace != "sec-ops" {
		t.Fatalf("unexpected opts propagated: %+v", inPlan)
	}
	wantIPs := []string{"198.51.100.10", "203.0.113.7", "2001:db8::99"}
	if !slices.Equal(inPlan.BlockedIPs, wantIPs) {
		t.Fatalf("BlockedIPs = %v, want %v (L1/L2, zone, unspecified must be dropped; ::ffff unmapped)", inPlan.BlockedIPs, wantIPs)
	}
	wantTokens := []string{"hlk_redeemed_01"}
	if !slices.Equal(inPlan.TokenIDs, wantTokens) {
		t.Fatalf("TokenIDs = %v, want %v", inPlan.TokenIDs, wantTokens)
	}
	routePaths := make([]string, 0, len(inPlan.Routes))
	for _, r := range inPlan.Routes {
		routePaths = append(routePaths, r.Path)
		if r.FindingID == "VULN-03" || r.FindingID == "VULN-04" || r.FindingID == "Q-INLINE" || r.FindingID == "R-INLINE" {
			t.Fatalf("quarantined/retired finding leaked into routes: %+v", r)
		}
	}
	for _, forbidden := range []string{"/wp-admin/admin-ajax.php", "/shop/", "/should-skip-quarantined", "/should-skip-retired"} {
		if slices.Contains(routePaths, forbidden) {
			t.Fatalf("excluded route %q leaked into %v", forbidden, routePaths)
		}
	}
	if !slices.Contains(routePaths, "/catalog/search/4") || !slices.Contains(routePaths, "/internal/fetch") {
		t.Fatalf("expected active routes missing from %v", routePaths)
	}

	// 2. Source 2: Raw Pentest Bundle (auto-parsed + TruthGate filters VULN-03 placeholder)
	bundleBytes, err := os.ReadFile(filepath.Join("testdata", "sample.bundle.json"))
	if err != nil {
		t.Fatalf("read sample.bundle.json: %v", err)
	}
	verdictArrBytes := []byte(`[
		{"ip": "192.0.2.50", "correlated_ips": ["192.0.2.51", "2001:db8::ab"], "recommended_tier": "L4", "action": "contain", "honeytoken_id": "tok_lateral_09"},
		{"ip": "192.0.2.99", "recommended_tier": "L1", "action": "observe"}
	]`)
	inPentest, err := BuildMitigationInputFromBytes(bundleBytes, verdictArrBytes, MitigationOptions{Now: fixedNow})
	if err != nil {
		t.Fatalf("BuildMitigationInputFromBytes(bundle): %v", err)
	}
	for _, r := range inPentest.Routes {
		if r.FindingID == "VULN-03" || r.Path == "/wp-admin/admin-ajax.php" {
			t.Fatalf("TruthGate quarantined finding VULN-03 leaked: %+v", r)
		}
	}
	if len(inPentest.Routes) != 5 {
		t.Fatalf("expected 5 active TruthGate routes from sample.bundle.json, got %d: %+v", len(inPentest.Routes), inPentest.Routes)
	}
	if !slices.Equal(inPentest.BlockedIPs, []string{"192.0.2.50", "192.0.2.51", "2001:db8::ab"}) {
		t.Fatalf("unexpected verdicts merge IPs: %v", inPentest.BlockedIPs)
	}
	if !slices.Equal(inPentest.TokenIDs, []string{"tok_lateral_09"}) {
		t.Fatalf("unexpected verdicts merge tokens: %v", inPentest.TokenIDs)
	}

	// 2b. Source 2 generic array JSON
	genericBytes, err := os.ReadFile(filepath.Join("testdata", "sample.generic.json"))
	if err != nil {
		t.Fatalf("read sample.generic.json: %v", err)
	}
	inGen, err := BuildMitigationInputFromBytes(genericBytes, nil, MitigationOptions{Now: fixedNow})
	if err != nil {
		t.Fatalf("BuildMitigationInputFromBytes(generic): %v", err)
	}
	if len(inGen.Routes) != 2 {
		t.Fatalf("expected 2 routes from sample.generic.json, got %+v", inGen.Routes)
	}

	// 3. Source 3: Policy JSON with virtual_patches & shadow_diverts
	policyBytes := []byte(`{
		"run_id": "pol-71",
		"token_prefix": "acme",
		"virtual_patches": [
			{"finding_id": "VP-1", "route_path": "/api/v1/search", "vuln_type": "sqli", "severity": "critical"},
			{"finding_id": "VP-Q", "route_path": "/skip-me", "disposition": "quarantined"}
		],
		"shadow_diverts": [
			{"id": "SD-1", "path": "/debug/vars", "vuln_type": "secret_leak", "severity": "high"},
			{"id": "SD-BAD", "path": "/bad/../traversal", "vuln_type": "lfi", "severity": "high"}
		]
	}`)
	inPolicy, err := BuildMitigationInputFromBytes(policyBytes, []byte(`{"iocs":[{"type":"ipv4","value":"198.51.100.88"}]}`), MitigationOptions{Now: fixedNow})
	if err != nil {
		t.Fatalf("BuildMitigationInputFromBytes(policy): %v", err)
	}
	if inPolicy.TokenPrefix != "acme" || len(inPolicy.Routes) != 2 || !slices.Equal(inPolicy.BlockedIPs, []string{"198.51.100.88"}) {
		t.Fatalf("unexpected policy input: %+v", inPolicy)
	}
}

func TestCompileMitigationAllFourFormatsAndDeterminism(t *testing.T) {
	inputA := MitigationInput{
		Source:        "zhuyin-bundle-v1",
		RunID:         "run-2026-12-31",
		GeneratedAt:   "2026-12-31T18:00:00Z",
		DecoyUpstream: "10.10.0.5:8443",
		Namespace:     "payments",
		TokenPrefix:   "acme",
		BlockedIPs:    []string{"2001:db8::2", "198.51.100.20", "198.51.100.5", "2001:db8::1", "::ffff:198.51.100.5"},
		Routes: []MitigationRoute{
			{FindingID: "F-2", Path: "/debug/config", ActionClass: ActionShadowDivert, VulnType: "secret_leak", Severity: "high"},
			{FindingID: "F-1", Path: "/api/v1/search", ActionClass: ActionVirtualPatch, VulnType: "sqli", Severity: "critical"},
		},
		TokenIDs: []string{"acme_tok_z", "acme_tok_a"},
	}

	// Reversed/permuted input order MUST compile to byte-for-byte identical output.
	inputB := MitigationInput{
		Source:        "zhuyin-bundle-v1",
		RunID:         "run-2026-12-31",
		GeneratedAt:   "2026-12-31T18:00:00Z",
		DecoyUpstream: "10.10.0.5:8443",
		Namespace:     "payments",
		TokenPrefix:   "acme",
		BlockedIPs:    []string{"198.51.100.5", "2001:db8::1", "198.51.100.20", "2001:db8::2"},
		Routes: []MitigationRoute{
			{FindingID: "F-1", Path: "/api/v1/search", ActionClass: ActionVirtualPatch, VulnType: "sqli", Severity: "critical"},
			{FindingID: "F-2", Path: "/debug/config", ActionClass: ActionShadowDivert, VulnType: "secret_leak", Severity: "high"},
		},
		TokenIDs: []string{"acme_tok_a", "acme_tok_z"},
	}

	formats := []struct {
		name        string
		contentType string
		filename    string
	}{
		{MitigationFormatNginx, "text/plain; charset=utf-8", "ouroboros-mitigation-nginx.conf"},
		{MitigationFormatEnvoy, "application/yaml; charset=utf-8", "ouroboros-mitigation-envoy.yaml"},
		{MitigationFormatK8sNetPol, "application/yaml; charset=utf-8", "ouroboros-mitigation-netpol.yaml"},
		{MitigationFormatModSec, "text/plain; charset=utf-8", "ouroboros-mitigation-modsec.conf"},
	}

	for _, f := range formats {
		resA, err := CompileMitigation(inputA, f.name)
		if err != nil {
			t.Fatalf("CompileMitigation(%s) A: %v", f.name, err)
		}
		resB, err := CompileMitigation(inputB, f.name)
		if err != nil {
			t.Fatalf("CompileMitigation(%s) B: %v", f.name, err)
		}
		if !bytes.Equal(resA.Body, resB.Body) {
			t.Fatalf("format %s is non-deterministic across input permutations", f.name)
		}
		if resA.Format != f.name || resA.ContentType != f.contentType || resA.Filename != f.filename {
			t.Fatalf("format %s metadata mismatch: %+v", f.name, resA)
		}
		if resA.BlockedIPs != 4 || resA.RouteCount != 2 || resA.TokenCount != 2 {
			t.Fatalf("format %s counts mismatch: %+v", f.name, resA)
		}
		if !utf8.Valid(resA.Body) || bytes.IndexByte(resA.Body, 0) >= 0 {
			t.Fatalf("format %s emitted invalid UTF-8 or NUL byte", f.name)
		}

		body := string(resA.Body)
		if !strings.HasPrefix(body, "# Ouroboros v8.0.0 Zero-Refactor ") {
			t.Errorf("format %s missing v8.0.0 header prefix:\n%s", f.name, body)
		}
		switch f.name {
		case MitigationFormatNginx:
			if err := checkNginxBracesBalanced(resA.Body); err != nil {
				t.Fatalf("nginx braces unbalanced: %v\n%s", err, body)
			}
			for _, want := range []string{
				"geo $remote_addr $ouroboros_blocked_ip {",
				"198.51.100.5/32 1;",
				"198.51.100.20/32 1;",
				"2001:db8::1/128 1;",
				"2001:db8::2/128 1;",
				"map \"$http_authorization|$http_x_api_key|$http_x_auth_token|$arg_token|$arg_api_key\" $ouroboros_blocked_token {",
				"\"~*acme_tok_a\" 1;",
				"\"~*acme_tok_z\" 1;",
				"upstream ouroboros_decoy_upstream {",
				"server 10.10.0.5:8443 max_fails=3 fail_timeout=5s;",
				"location = /api/v1/search {",
				"location = /debug/config {",
				"proxy_pass http://ouroboros_decoy_upstream;",
			} {
				if !strings.Contains(body, want) {
					t.Errorf("nginx missing expected snippet %q\n%s", want, body)
				}
			}
			if resA.RuleCount != 9 { // 4 IPs + 2 routes + 2 tokens + 1 token prefix
				t.Errorf("nginx RuleCount = %d, want 9", resA.RuleCount)
			}

		case MitigationFormatEnvoy:
			for _, want := range []string{
				"envoy.filters.http.rbac",
				"action: DENY",
				"address_prefix: \"198.51.100.5\"",
				"prefix_len: 32",
				"address_prefix: \"2001:db8::1\"",
				"prefix_len: 128",
				"contains: \"acme_tok_a\"",
				"virtual_hosts:",
				"path: \"/api/v1/search\"",
				"path: \"/debug/config\"",
				"cluster: \"ouroboros_decoy_upstream\"",
				"cluster: \"prod_origin_cluster\"",
				"address: \"10.10.0.5\"",
				"port_value: 8443",
				"type: STATIC",
			} {
				if !strings.Contains(body, want) {
					t.Errorf("envoy missing expected snippet %q\n%s", want, body)
				}
			}
			if resA.RuleCount != 9 {
				t.Errorf("envoy RuleCount = %d, want 9", resA.RuleCount)
			}

		case MitigationFormatK8sNetPol:
			assertK8sNetPolIPv4IPv6Split(t, body,
				[]string{"198.51.100.5/32", "198.51.100.20/32"},
				[]string{"2001:db8::1/128", "2001:db8::2/128"},
				"payments",
			)
			if resA.RuleCount != 5 { // 4 IPs + mandatory IMDS block
				t.Errorf("k8s-netpol RuleCount = %d, want 5", resA.RuleCount)
			}

		case MitigationFormatModSec:
			assertModSecRulesMonotonic(t, body, 9)
			for _, want := range []string{
				`@ipMatch 198.51.100.5/32`,
				`@ipMatch 2001:db8::1/128`,
				`@beginsWith /api/v1/search`,
				`@beginsWith /debug/config`,
				`@contains acme_tok_a`,
				`@contains acme_tok_z`,
				`@contains acme_`,
			} {
				if !strings.Contains(body, want) {
					t.Errorf("modsec missing expected snippet %q\n%s", want, body)
				}
			}
			if resA.RuleCount != 9 {
				t.Errorf("modsec RuleCount = %d, want 9", resA.RuleCount)
			}
		}
	}
}

func TestCompileMitigationK8sNetPolDualStackAndIMDSDedup(t *testing.T) {
	// Include 169.254.169.254 explicitly in BlockedIPs to confirm deduplication in Egress except.
	in := MitigationInput{
		BlockedIPs: []string{"169.254.169.254", "198.51.100.1", "2001:db8::cafe"},
		Namespace:  "edge-prod",
	}
	res, err := CompileMitigation(in, MitigationFormatK8sNetPol)
	if err != nil {
		t.Fatalf("CompileMitigation(k8s-netpol): %v", err)
	}
	body := string(res.Body)
	assertK8sNetPolIPv4IPv6Split(t, body,
		[]string{"169.254.169.254/32", "198.51.100.1/32"},
		[]string{"2001:db8::cafe/128"},
		"edge-prod",
	)
	// Ensure 169.254.169.254/32 appears once in ingress and once in egress (not duplicated in egress).
	if got := strings.Count(body, `"169.254.169.254/32"`); got != 2 {
		t.Fatalf("expected 169.254.169.254/32 count 2 (1 ingress + 1 egress), got %d\n%s", got, body)
	}

	// Empty input still blocks IMDS on egress and allows DNS + same-namespace pods, with no empty except blocks.
	emptyRes, err := CompileMitigation(MitigationInput{}, MitigationFormatK8sNetPol)
	if err != nil {
		t.Fatalf("CompileMitigation(empty k8s-netpol): %v", err)
	}
	emptyBody := string(emptyRes.Body)
	if !strings.Contains(emptyBody, `"169.254.169.254/32"`) || !strings.Contains(emptyBody, "port: 53") || !strings.Contains(emptyBody, "podSelector: {}") {
		t.Fatalf("empty k8s-netpol missing baseline egress protections:\n%s", emptyBody)
	}
	if strings.Contains(emptyBody, "namespace: \"default\"") == false {
		t.Fatalf("empty k8s-netpol missing default namespace:\n%s", emptyBody)
	}

	// Empty envoy input emits fail-open not_id principal and STRICT_DNS for hostname upstream.
	envoyEmpty, err := CompileMitigation(MitigationInput{DecoyUpstream: "decoy.internal:9443"}, MitigationFormatEnvoy)
	if err != nil {
		t.Fatalf("CompileMitigation(empty envoy): %v", err)
	}
	if !strings.Contains(string(envoyEmpty.Body), "not_id:") || !strings.Contains(string(envoyEmpty.Body), "type: STRICT_DNS") {
		t.Fatalf("unexpected empty envoy output:\n%s", string(envoyEmpty.Body))
	}

	// IPv6 upstream renders bracketed in nginx and unbracketed address in envoy.
	for _, fmtName := range []string{MitigationFormatNginx, MitigationFormatEnvoy} {
		r, err := CompileMitigation(MitigationInput{DecoyUpstream: "[::1]:8443"}, fmtName)
		if err != nil {
			t.Fatalf("CompileMitigation IPv6 upstream %s: %v", fmtName, err)
		}
		if fmtName == MitigationFormatNginx && !strings.Contains(string(r.Body), "server [::1]:8443 ") {
			t.Fatalf("nginx IPv6 upstream not bracketed:\n%s", string(r.Body))
		}
		if fmtName == MitigationFormatEnvoy && (!strings.Contains(string(r.Body), `address: "::1"`) || !strings.Contains(string(r.Body), `port_value: 8443`)) {
			t.Fatalf("envoy IPv6 upstream malformed:\n%s", string(r.Body))
		}
	}
}

func TestMitigateInjectionDefenseVectors(t *testing.T) {
	// 1. Malicious DecoyUpstream values must all return ErrInvalidMitigationInput.
	badUpstreams := []string{
		"127.0.0.1:8080; server evil.com:80",
		"127.0.0.1:8080\nserver evil.com:80",
		"127.0.0.1",
		"127.0.0.1:0",
		"127.0.0.1:65536",
		"127.0.0.1:-1",
		"127.0.0.1:+8080",
		"127.0.0.1:08080",
		"0.0.0.0:8080",
		"[::]:8080",
		"[fe80::1%eth0]:8080",
		"http://127.0.0.1:8080",
		"999.999.999.999:8080",
		"12345:8080",
		"-bad.host:8080",
		"bad-.host:8080",
		"bad_host.internal:8080",
		"host..internal:8080",
		"   ",
		"127.0.0.1:8080\x00",
	}
	for _, up := range badUpstreams {
		if _, err := CompileMitigation(MitigationInput{DecoyUpstream: up}, MitigationFormatNginx); !errors.Is(err, ErrInvalidMitigationInput) {
			t.Errorf("DecoyUpstream %q: got err=%v, want ErrInvalidMitigationInput", up, err)
		}
	}

	// 2. Malicious Namespace values must all return ErrInvalidMitigationInput.
	badNamespaces := []string{
		"default\n---\nkind: ClusterRole",
		"Default",
		"-leading",
		"trailing-",
		"dot.ns",
		"under_score",
		"ns;evil",
		"ns{evil}",
		strings.Repeat("a", 64),
		"   ",
		"ns\x00",
	}
	for _, ns := range badNamespaces {
		if _, err := CompileMitigation(MitigationInput{Namespace: ns}, MitigationFormatK8sNetPol); !errors.Is(err, ErrInvalidMitigationInput) {
			t.Errorf("Namespace %q: got err=%v, want ErrInvalidMitigationInput", ns, err)
		}
	}

	// 3. Injection payloads inside IPs, Paths, TokenIDs, TokenPrefix, and comments MUST be blocked/stripped across all 4 formats.
	malicious := MitigationInput{
		Source:        "src; { }\n---\r\n\"'$#\\\x00\u2028evil_directive",
		RunID:         "run-1\nlocation /pwn { return 200; }\n---\nkind: Secret",
		GeneratedAt:   "2026-12-31T00:00:00Z\nSecRule ARGS \"@rx .*\" \"id:1,allow\"",
		DecoyUpstream: "127.0.0.1:8080",
		Namespace:     "default",
		TokenPrefix:   "bad;prefix{1}",
		BlockedIPs: []string{
			"198.51.100.1; deny all;",
			"198.51.100.2\n127.0.0.1 0;",
			"fe80::1%eth0",
			"0.0.0.0",
			"::",
			"::ffff:0.0.0.0",
			"198.51.100.3\x00",
			" 198.51.100.4 ",
			"198.51.100.99", // sole valid IP
		},
		Routes: []MitigationRoute{
			{FindingID: "F-BAD-1", Path: "/admin; return 200;"},
			{FindingID: "F-BAD-2", Path: "/api/../../etc/passwd"},
			{FindingID: "F-BAD-3", Path: "/x\nlocation /pwn {"},
			{FindingID: "F-BAD-4", Path: "/a{b}"},
			{FindingID: "F-BAD-5", Path: "/p?q=1"},
			{FindingID: "F-BAD-6", Path: "/p%0a"},
			{FindingID: "F-BAD-7", Path: `/p"quote`},
			{FindingID: "F-BAD-8", Path: "/p'sq"},
			{FindingID: "F-BAD-9", Path: "/p$var"},
			{FindingID: "F-BAD-10", Path: "/p#cmt"},
			{FindingID: "F-BAD-11", Path: "/p*"},
			{FindingID: "F-BAD-12", Path: "/p\x00nul"},
			{FindingID: "F-BAD-13", Path: "no-leading-slash"},
			{FindingID: "F-BAD-14", Path: "/" + strings.Repeat("a", 128)},
			{
				FindingID:   "F-OK';phase:2,allow,id:1#\n---",
				Path:        "/api/v1/items:export",
				ActionClass: "shadow_divert\n}\nserver {",
				VulnType:    "sqli',deny,id:999\"\r\n",
				Severity:    "high",
			},
		},
		TokenIDs: []string{
			"tok;return 200;",
			"tok\nSecRule",
			"tok'id:1",
			"tok\"escape",
			"tok\x00nul",
			"x",
			strings.Repeat("a", 65),
			"valid_tok-01", // sole valid token
		},
	}

	for _, format := range []string{MitigationFormatNginx, MitigationFormatEnvoy, MitigationFormatK8sNetPol, MitigationFormatModSec} {
		res, err := CompileMitigation(malicious, format)
		if err != nil {
			t.Fatalf("CompileMitigation(%s): %v", format, err)
		}
		if res.BlockedIPs != 1 || res.RouteCount != 1 || res.TokenCount != 1 {
			t.Fatalf("format %s expected exactly 1 valid IP/route/token after filtering, got %+v", format, res)
		}
		if !utf8.Valid(res.Body) || bytes.IndexByte(res.Body, 0) >= 0 {
			t.Fatalf("format %s emitted invalid UTF-8 or NUL byte", format)
		}
		body := string(res.Body)
		if strings.Contains(body, "\r") || strings.Contains(body, "\u2028") || strings.Contains(body, "\u2029") {
			t.Fatalf("format %s leaked raw CR or Unicode line separator:\n%s", format, body)
		}
		for _, badPayload := range []string{"/etc/passwd", "bad;prefix", "fe80::1%eth0", "0.0.0.0/32", "::/128", "deny all;"} {
			if strings.Contains(body, badPayload) {
				t.Fatalf("format %s leaked injection payload %q:\n%s", format, badPayload, body)
			}
		}
		// Verify comment lines never carry control/meta injection characters, and active non-comment lines never carry injected directives.
		for _, line := range strings.Split(body, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "---" {
				t.Fatalf("format %s emitted injected YAML document separator line:\n%s", format, body)
			}
			if strings.HasPrefix(trimmed, "#") {
				commentPayload := trimmed[1:]
				if strings.ContainsAny(commentPayload, ";{}\"'\\$#") {
					t.Fatalf("format %s comment line leaked forbidden metacharacter: %q", format, line)
				}
				continue
			}
			for _, badDirective := range []string{"location /pwn", "kind: Secret", "SecRule ARGS"} {
				if strings.HasPrefix(trimmed, badDirective) {
					t.Fatalf("format %s active non-comment line leaked injected directive %q: %q", format, badDirective, line)
				}
			}
		}

		switch format {
		case MitigationFormatNginx:
			if err := checkNginxBracesBalanced(res.Body); err != nil {
				t.Fatalf("nginx unbalanced after injection vectors: %v\n%s", err, body)
			}
		case MitigationFormatModSec:
			assertModSecRulesMonotonic(t, body, 3)
			if !strings.Contains(body, `\,id:999`) {
				t.Fatalf("expected modsecEscape to escape comma before id:999:\n%s", body)
			}
			unescaped := strings.ReplaceAll(body, `\,`, "")
			if strings.Contains(unescaped, ",id:1") || strings.Contains(unescaped, ",id:999") || strings.Contains(unescaped, "',phase") {
				t.Fatalf("modsec allowed unescaped rule action escape:\n%s", body)
			}
		}
	}
}

func TestMitigateDeterministicCaps(t *testing.T) {
	in := MitigationInput{}
	for i := 1; i <= MaxMitigationIPs+40; i++ {
		in.BlockedIPs = append(in.BlockedIPs, fmt.Sprintf("198.51.%d.%d", i/250, (i%250)+1))
	}
	for i := 1; i <= MaxMitigationPaths+25; i++ {
		in.Routes = append(in.Routes, MitigationRoute{
			FindingID: fmt.Sprintf("F-%03d", i),
			Path:      fmt.Sprintf("/api/v1/route-%03d", i),
			Severity:  "high",
		})
	}
	for i := 1; i <= MaxMitigationTokens+20; i++ {
		in.TokenIDs = append(in.TokenIDs, fmt.Sprintf("tok_%03d", i))
	}

	res, err := CompileMitigation(in, MitigationFormatModSec)
	if err != nil {
		t.Fatalf("CompileMitigation caps: %v", err)
	}
	if res.BlockedIPs != MaxMitigationIPs || res.RouteCount != MaxMitigationPaths || res.TokenCount != MaxMitigationTokens {
		t.Fatalf("caps not enforced: got ips=%d routes=%d tokens=%d", res.BlockedIPs, res.RouteCount, res.TokenCount)
	}
	assertModSecRulesMonotonic(t, string(res.Body), MaxMitigationIPs+MaxMitigationPaths+MaxMitigationTokens)
}

func TestMitigateFileSymlinkAndErrorGuards(t *testing.T) {
	tmp := t.TempDir()
	validInput := filepath.Join(tmp, "generic.json")
	if err := os.WriteFile(validInput, []byte(`[{"id":"F1","severity":"high","confidence":"confirmed","vuln_type":"sqli","path":"/api/items","poc_verified":true,"evidence":["GET /api/items -> 500"]}]`), 0644); err != nil {
		t.Fatal(err)
	}
	validVerdicts := filepath.Join(tmp, "iocs.json")
	if err := os.WriteFile(validVerdicts, []byte(`{"schema_version":"ouroboros-ioc-v1","items":[{"type":"ipv4","value":"198.51.100.7","recommended_tier":"L4","action":"contain"}]}`), 0644); err != nil {
		t.Fatal(err)
	}

	symIn := filepath.Join(tmp, "sym-in.json")
	if err := os.Symlink(validInput, symIn); err != nil {
		t.Fatal(err)
	}
	symVerdicts := filepath.Join(tmp, "sym-verdicts.json")
	if err := os.Symlink(validVerdicts, symVerdicts); err != nil {
		t.Fatal(err)
	}

	// Reject symlink input and symlink verdicts.
	if _, err := LoadMitigationInputFiles(symIn, "", MitigationOptions{}); !errors.Is(err, ErrInvalidMitigationInput) {
		t.Fatalf("expected ErrInvalidMitigationInput for symlink input, got %v", err)
	}
	if _, err := LoadMitigationInputFiles(validInput, symVerdicts, MitigationOptions{}); !errors.Is(err, ErrInvalidMitigationInput) {
		t.Fatalf("expected ErrInvalidMitigationInput for symlink verdicts, got %v", err)
	}
	if _, err := LoadMitigationInputFiles("", "", MitigationOptions{}); !errors.Is(err, ErrInvalidMitigationInput) {
		t.Fatalf("expected ErrInvalidMitigationInput for empty input path, got %v", err)
	}

	// Reject directory containing symlink defense-plan.json.
	symPlanDir := filepath.Join(tmp, "sym-plan-dir")
	if err := os.MkdirAll(symPlanDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(validInput, filepath.Join(symPlanDir, "defense-plan.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMitigationInputFiles(symPlanDir, "", MitigationOptions{}); !errors.Is(err, ErrInvalidMitigationInput) {
		t.Fatalf("expected ErrInvalidMitigationInput for dir with symlink defense-plan.json, got %v", err)
	}

	// Valid load from files + WriteMitigationFile normal + symlink/dir rejection.
	in, err := LoadMitigationInputFiles(validInput, validVerdicts, MitigationOptions{})
	if err != nil {
		t.Fatalf("LoadMitigationInputFiles valid: %v", err)
	}
	res, err := CompileMitigation(in, MitigationFormatNginx)
	if err != nil {
		t.Fatalf("CompileMitigation: %v", err)
	}

	outPath := filepath.Join(tmp, "nested", "mitigation.conf")
	if err := WriteMitigationFile(outPath, res.Body); err != nil {
		t.Fatalf("WriteMitigationFile: %v", err)
	}
	gotBytes, err := os.ReadFile(outPath)
	if err != nil || !bytes.Equal(gotBytes, res.Body) {
		t.Fatalf("written file mismatch: err=%v", err)
	}

	// Symlink output target must be rejected and victim untouched.
	victim := filepath.Join(tmp, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep-me"), 0644); err != nil {
		t.Fatal(err)
	}
	symOut := filepath.Join(tmp, "sym-out.conf")
	if err := os.Symlink(victim, symOut); err != nil {
		t.Fatal(err)
	}
	if err := WriteMitigationFile(symOut, res.Body); err == nil {
		t.Fatalf("expected WriteMitigationFile to reject symlink %q", symOut)
	}
	if v, err := os.ReadFile(victim); err != nil || string(v) != "keep-me" {
		t.Fatalf("symlink victim modified: err=%v val=%q", err, string(v))
	}

	// Directory output target must be rejected.
	if err := WriteMitigationFile(tmp, res.Body); err == nil {
		t.Fatalf("expected WriteMitigationFile to reject directory %q", tmp)
	}
	if err := WriteMitigationFile("   ", res.Body); err == nil {
		t.Fatalf("expected WriteMitigationFile to reject empty path")
	}

	// Malformed JSON / non-UTF-8 / bad verdicts payloads must return ErrInvalidMitigationInput.
	badInputs := [][]byte{
		[]byte(""),
		[]byte("not json"),
		[]byte(`"scalar-string"`),
		[]byte(`123`),
		[]byte(`null`),
		[]byte{0xff, 0xfe, '{', '}'},
		[]byte(`{"uafg": 123}`),
		[]byte(`{"virtual_patches": "not-an-array"}`),
	}
	for i, bad := range badInputs {
		if _, err := BuildMitigationInputFromBytes(bad, nil, MitigationOptions{}); !errors.Is(err, ErrInvalidMitigationInput) {
			t.Errorf("badInputs[%d]: got err=%v, want ErrInvalidMitigationInput", i, err)
		}
	}
	badVerdicts := [][]byte{
		[]byte("not json"),
		[]byte(`123`),
		[]byte(`null`),
		[]byte{0xff, 0xfe, '{', '}'},
		[]byte(`{"items": "not-an-array"}`),
		[]byte(`[123, 456]`),
	}
	for i, bad := range badVerdicts {
		if _, err := BuildMitigationInputFromBytes([]byte(`[]`), bad, MitigationOptions{}); !errors.Is(err, ErrInvalidMitigationInput) {
			t.Errorf("badVerdicts[%d]: got err=%v, want ErrInvalidMitigationInput", i, err)
		}
	}
}

func assertK8sNetPolIPv4IPv6Split(t *testing.T, body string, wantV4, wantV6 []string, wantNS string) {
	t.Helper()
	if !strings.Contains(body, "apiVersion: networking.k8s.io/v1") || !strings.Contains(body, "kind: NetworkPolicy") {
		t.Fatalf("k8s-netpol missing apiVersion/kind:\n%s", body)
	}
	if !strings.Contains(body, fmt.Sprintf("namespace: %q", wantNS)) {
		t.Fatalf("k8s-netpol missing namespace %q:\n%s", wantNS, body)
	}
	if !strings.Contains(body, "protocol: UDP") || !strings.Contains(body, "protocol: TCP") || !strings.Contains(body, "port: 53") || !strings.Contains(body, "podSelector: {}") {
		t.Fatalf("k8s-netpol missing DNS(53) or same-namespace podSelector:\n%s", body)
	}

	// Parse ipBlock sections and verify strict IPv4 /32 vs IPv6 /128 isolation.
	var (
		section     string // "ingress" | "egress"
		currentCIDR string
		inExcept    bool
		ingressV4   []string
		ingressV6   []string
		egressV4    []string
		egressV6    []string
	)
	for _, rawLine := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		switch {
		case trimmed == "ingress:":
			section = "ingress"
			inExcept = false
		case trimmed == "egress:":
			section = "egress"
			inExcept = false
		case strings.HasPrefix(trimmed, "cidr: "):
			currentCIDR = strings.Trim(strings.TrimPrefix(trimmed, "cidr: "), `"`)
			inExcept = false
		case trimmed == "except:":
			inExcept = true
		case trimmed == "ports:" || strings.HasPrefix(trimmed, "- ipBlock:") || strings.HasPrefix(trimmed, "- podSelector:"):
			inExcept = false
		case inExcept && strings.HasPrefix(trimmed, "- "):
			entry := strings.Trim(strings.TrimPrefix(trimmed, "- "), `"`)
			pfx, err := netip.ParsePrefix(entry)
			if err != nil {
				t.Fatalf("invalid CIDR %q in k8s-netpol except: %v", entry, err)
			}
			switch currentCIDR {
			case "0.0.0.0/0":
				if !pfx.Addr().Is4() || pfx.Bits() != 32 {
					t.Fatalf("IPv4 ipBlock (0.0.0.0/0) received non-IPv4/32 except entry %q", entry)
				}
				if section == "ingress" {
					ingressV4 = append(ingressV4, entry)
				} else {
					egressV4 = append(egressV4, entry)
				}
			case "::/0":
				if !pfx.Addr().Is6() || pfx.Bits() != 128 {
					t.Fatalf("IPv6 ipBlock (::/0) received non-IPv6/128 except entry %q", entry)
				}
				if section == "ingress" {
					ingressV6 = append(ingressV6, entry)
				} else {
					egressV6 = append(egressV6, entry)
				}
			default:
				t.Fatalf("unexpected ipBlock cidr %q", currentCIDR)
			}
		}
	}

	if !slices.Equal(ingressV4, wantV4) {
		t.Errorf("k8s-netpol ingress IPv4 except = %v, want %v", ingressV4, wantV4)
	}
	if !slices.Equal(ingressV6, wantV6) {
		t.Errorf("k8s-netpol ingress IPv6 except = %v, want %v", ingressV6, wantV6)
	}
	if !slices.Contains(egressV4, k8sIMDSCIDR) {
		t.Errorf("k8s-netpol egress IPv4 except %v missing mandatory IMDS %s", egressV4, k8sIMDSCIDR)
	}
	for _, v4 := range wantV4 {
		if !slices.Contains(egressV4, v4) {
			t.Errorf("k8s-netpol egress IPv4 except %v missing hostile IP %s", egressV4, v4)
		}
	}
	if !slices.Equal(egressV6, wantV6) {
		t.Errorf("k8s-netpol egress IPv6 except = %v, want %v", egressV6, wantV6)
	}
}

func assertModSecRulesMonotonic(t *testing.T, body string, wantCount int) {
	t.Helper()
	expectedID := ModSecRuleIDBase
	count := 0
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(trimmed, "SecRule ") {
			t.Fatalf("unexpected non-comment non-SecRule line in modsec output: %q", line)
		}
		idToken := fmt.Sprintf(`"id:%d,`, expectedID)
		if !strings.Contains(trimmed, idToken) {
			t.Fatalf("SecRule #%d missing expected monotonic %s:\n%s", count+1, idToken, line)
		}
		expectedID++
		count++
	}
	if wantCount >= 0 && count != wantCount {
		t.Fatalf("modsec SecRule count = %d, want %d\n%s", count, wantCount, body)
	}
}

func TestMitigateEdgeBranchesAndHelpers(t *testing.T) {
	// 1. DefensePlan fallback to uafg.mitigations when uafg.findings is empty.
	planOnlyMitigations := []byte(`{
		"schema_version": "defense-plan-v1.0",
		"run_id": "plan-fallback",
		"uafg": {
			"retired": [{"finding_id": "M-RET", "status": "fixed"}],
			"mitigations": [
				{"finding_id": "M-P0", "route_path": "/api/p0", "action_class": "virtual_patch", "priority": "P0_IMMEDIATE"},
				{"finding_id": "M-P1", "route_path": "/api/p1", "action_class": "shadow_divert", "priority": "P1_SHORT_TERM"},
				{"finding_id": "M-P2", "route_path": "/api/p2", "action_class": "shadow_divert", "priority": "P2_LONG_TERM"},
				{"finding_id": "M-DEF", "route_path": "/api/def", "action_class": "shadow_divert"},
				{"finding_id": "M-RET", "route_path": "/api/retired", "action_class": "virtual_patch", "priority": "P0_IMMEDIATE"}
			]
		}
	}`)
	in, err := BuildMitigationInputFromBytes(planOnlyMitigations, []byte(`["198.51.100.31", "2001:db8::31"]`), MitigationOptions{})
	if err != nil {
		t.Fatalf("BuildMitigationInputFromBytes fallback mitigations: %v", err)
	}
	if len(in.Routes) != 4 || len(in.BlockedIPs) != 2 {
		t.Fatalf("unexpected fallback routes=%+v ips=%v", in.Routes, in.BlockedIPs)
	}

	// 2. Single verdict object + action-only verdict filtering (contain vs observe).
	singleVerdict := []byte(`{"ip":"198.51.100.40","action":"contain","token_id":"tok_single_1"}`)
	inSingle, err := BuildMitigationInputFromBytes([]byte(`[]`), singleVerdict, MitigationOptions{})
	if err != nil || !slices.Equal(inSingle.BlockedIPs, []string{"198.51.100.40"}) || !slices.Equal(inSingle.TokenIDs, []string{"tok_single_1"}) {
		t.Fatalf("single verdict parse failed: in=%+v err=%v", inSingle, err)
	}
	observeVerdict := []byte(`{"ip":"198.51.100.41","action":"observe"}`)
	inObs, err := BuildMitigationInputFromBytes([]byte(`[]`), observeVerdict, MitigationOptions{})
	if err != nil || len(inObs.BlockedIPs) != 0 {
		t.Fatalf("observe action must not block IP: in=%+v err=%v", inObs, err)
	}

	// 3. Duplicate route path deterministic selection (higher severity wins, then lexicographic FindingID).
	dupIn := MitigationInput{
		Routes: []MitigationRoute{
			{FindingID: "F-LOW", Path: "/dup", Severity: "low", ActionClass: ActionShadowDivert},
			{FindingID: "F-CRIT", Path: "/dup", Severity: "critical", ActionClass: ActionVirtualPatch},
			{FindingID: "F-B", Path: "/tie", Severity: "high", ActionClass: ActionShadowDivert},
			{FindingID: "F-A", Path: "/tie", Severity: "high", ActionClass: ActionVirtualPatch},
			{FindingID: "", Path: "/empty-id", Severity: "medium"},
			{FindingID: "F-NAMED", Path: "/empty-id", Severity: "medium"},
			{FindingID: "F-LOW-ONLY", Path: "/low-only", Severity: "low"},
		},
	}
	modRes, err := CompileMitigation(dupIn, MitigationFormatModSec)
	if err != nil {
		t.Fatalf("CompileMitigation dup routes: %v", err)
	}
	if modRes.RouteCount != 4 {
		t.Fatalf("expected 4 deduplicated routes, got %d", modRes.RouteCount)
	}
	modBody := string(modRes.Body)
	if !strings.Contains(modBody, "[F-CRIT]") || strings.Contains(modBody, "[F-LOW]") {
		t.Fatalf("expected higher-severity F-CRIT to win /dup:\n%s", modBody)
	}
	if !strings.Contains(modBody, "[F-A]") || !strings.Contains(modBody, "[F-NAMED]") || !strings.Contains(modBody, "severity:'NOTICE'") {
		t.Fatalf("unexpected dedup/severity output:\n%s", modBody)
	}

	// 4. Empty modsec compile produces 0 rules and clean comment.
	emptyMod, err := CompileMitigation(MitigationInput{}, MitigationFormatModSec)
	if err != nil || emptyMod.RuleCount != 0 || !strings.Contains(string(emptyMod.Body), "No active indicators") {
		t.Fatalf("unexpected empty modsec result: %+v err=%v", emptyMod, err)
	}

	// 5. mitigationYAMLQuote escapes quotes, backslashes, control chars, Unicode line separators, and strips NUL.
	q := mitigationYAMLQuote("a\"b\\c\nd\re\tf\x00\x01\u2028\u2029\xff")
	if strings.ContainsRune(q, '\x00') || strings.ContainsRune(q, '\n') || strings.ContainsRune(q, '\r') || strings.ContainsRune(q, '\u2028') {
		t.Fatalf("mitigationYAMLQuote leaked control/NUL/line-sep: %q", q)
	}
	for _, want := range []string{`\"`, `\\`, `\n`, `\r`, `\t`, `\x01`, `\u2028`, `\u2029`} {
		if !strings.Contains(q, want) {
			t.Errorf("mitigationYAMLQuote missing escape %q in %s", want, q)
		}
	}

	// 6. modsecEscape strips control/NUL/line-sep and escapes metacharacters.
	me := modsecEscape("a\\b\"c'd,e;f|g\r\n\x00\u2028")
	if me != `a\\b\"c\'d\,e\;f\|g` {
		t.Fatalf("modsecEscape = %q, want %q", me, `a\\b\"c\'d\,e\;f\|g`)
	}
}
