package bridge

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func FuzzBridgeCompileBundle(f *testing.F) {
	// Seed with all three JSON fixtures from testdata/.
	for _, name := range []string{
		"sample.bundle.json",
		"sample.defense-report.json",
		"sample.generic.json",
	} {
		if raw, err := os.ReadFile(filepath.Join("testdata", name)); err == nil && len(raw) > 0 {
			f.Add(raw)
		}
	}

	// Seed with malformed, placeholder, OpSec-tainted, and edge-case corpora.
	seeds := [][]byte{
		[]byte(``),
		[]byte(`{}`),
		[]byte(`[]`),
		[]byte(`{"findings":[]}`),
		[]byte(`[{"id":"F-PLACEHOLDER","severity":"high","confidence":"confirmed","vuln_type":"sqli","location":"https://app.example.test/api/{{tenant}}/items","steps":["GET /api/<filter_action>"],"poc_verified":true,"evidence_count":2}]`),
		[]byte(`[{"id":"F-OPSEC","severity":"high","confidence":"confirmed","vuln_type":"reflected_xss","cwe":["CWE-79"],"host":"helios-hlia.ouroboros.internal","location":"https://helios.internal/hl_sid/search?q=1","steps":["GET https://helios.internal/hl_sid/search?q=<script>alert(1)</script>"],"poc_verified":true,"evidence_count":2,"owner":"ouroboros-team"}]`),
		[]byte(`[{"id":"F-NUL\u00001","severity":"medium","confidence":"confirmed","vuln_type":"robustness","cwe":["CWE-20"],"location":"https://shop.example.test/items?arr[]=1","param":"arr\\","steps":["GET https://shop.example.test/items?arr[]=1 -> 500"],"poc_verified":true,"evidence_count":2}]`),
		[]byte(`{"schema":"zhuyin.assessment-bundle.v1","run":{"sessionId":"fuzz-1","runNumber":1,"title":"Ouroboros Helios"},"assets":[{"id":"A1","addressOrPath":"https://h-l-i-a.example.test/"}],"findings":[{"id":"V1","severity":"critical","confidence":"confirmed","vulnType":"ssrf","cwe":["CWE-918"],"assetId":"A1","location":"https://h-l-i-a.example.test/proxy?url=http://169.254.169.254","steps":["GET https://h-l-i-a.example.test/proxy?url=http://169.254.169.254"],"pocVerified":true,"evidenceCount":2}]}`),
		[]byte{0xff, 0xfe, 0x00, '{', '}', '\n'},
	}
	for _, s := range seeds {
		f.Add(s)
	}

	fixedNow := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		raw, err := ParseAuto(data)
		if err != nil {
			return
		}
		res, err := Compile(raw, CompileOptions{Now: fixedNow})
		if err != nil {
			return
		}
		if res == nil || res.CompiledWorld == nil {
			t.Fatalf("Compile succeeded with nil EmitResult or CompiledWorld")
		}
		if len(res.ScenarioJSON) == 0 || len(res.ScenarioJSON) > scene.MaxConfigBytes {
			t.Fatalf("scenario.json size %d out of bounds (1..%d)", len(res.ScenarioJSON), scene.MaxConfigBytes)
		}
		if err := checkOpSecZeroLeak(res.ScenarioJSON); err != nil {
			t.Fatalf("scenario.json OpSec leak: %v", err)
		}
		if !json.Valid(res.ScenarioJSON) {
			t.Fatalf("emitted scenario.json is not valid JSON")
		}
		if !json.Valid(res.EnvoyRoutesJSON) {
			t.Fatalf("emitted envoy-routes.json is not valid JSON")
		}
		if !json.Valid(res.DefensePlanJSON) {
			t.Fatalf("emitted defense-plan.json is not valid JSON")
		}
		if !utf8.Valid(res.NginxConfig) {
			t.Fatalf("emitted nginx-defense.conf is not valid UTF-8")
		}
		if bytes.IndexByte(res.NginxConfig, 0) >= 0 {
			t.Fatalf("emitted nginx-defense.conf contains NUL byte")
		}
		if err := checkNginxBracesBalanced(res.NginxConfig); err != nil {
			t.Fatalf("emitted nginx-defense.conf unbalanced braces: %v", err)
		}
	})
}

func FuzzBridgeMitigateInjectionDefense(f *testing.F) {
	f.Add("198.51.100.10", "/api/v1/search", "acme_tok_01", "VULN-01", "127.0.0.1:8080", "default")
	f.Add("2001:db8::1", "/debug/vars", "hlk_abc-123", "VULN-02", "decoy.internal:8443", "prod-edge")
	f.Add("::ffff:198.51.100.5", "/catalog/items:export", "tok_valid", "F-3", "[::1]:9443", "ns-1")
	f.Add("198.51.100.1; deny all;", "/admin; return 200;", "tok\"; return 200;", "F\nlocation /evil { }\n---", "127.0.0.1:8080;evil", "ns\n---\nkind: Secret")
	f.Add("fe80::1%eth0", "/api/../../etc/passwd", "tok'id:1,allow", "F',phase:2,pass,id:1#'\x00\r\n", "0.0.0.0:8080", "UPPER")
	f.Add("0.0.0.0", "/x\x00\n{y}", "a", "\u2028---\u2029\"'\\$#;{}", "http://127.0.0.1:8080", "-bad")

	formats := []string{
		MitigationFormatNginx,
		MitigationFormatEnvoy,
		MitigationFormatK8sNetPol,
		MitigationFormatModSec,
	}

	f.Fuzz(func(t *testing.T, ip, path, tok, meta, upstream, ns string) {
		if len(ip) > 512 || len(path) > 512 || len(tok) > 512 || len(meta) > 512 || len(upstream) > 512 || len(ns) > 512 {
			return
		}

		// 1. Exercise upstream and namespace validation directly.
		_, _ = CompileMitigation(MitigationInput{
			DecoyUpstream: upstream,
			Namespace:     ns,
			BlockedIPs:    []string{ip},
		}, MitigationFormatNginx)

		// 2. Compile with valid defaults + fuzzed untrusted indicators across all 4 formats.
		in := MitigationInput{
			Source:        meta,
			RunID:         meta,
			GeneratedAt:   meta,
			DecoyUpstream: DefaultMitigationDecoyUpstream,
			Namespace:     DefaultMitigationNamespace,
			TokenPrefix:   tok,
			BlockedIPs:    []string{ip, "198.51.100.42", "2001:db8::42"},
			Routes: []MitigationRoute{
				{
					FindingID:   meta,
					Path:        path,
					ActionClass: meta,
					VulnType:    meta,
					Severity:    meta,
				},
				{
					FindingID:   "F-BASE",
					Path:        "/api/v1/health",
					ActionClass: ActionShadowDivert,
					VulnType:    "sqli",
					Severity:    "high",
				},
			},
			TokenIDs: []string{tok, "tok_base_01"},
		}

		for _, format := range formats {
			res, err := CompileMitigation(in, format)
			if err != nil {
				t.Fatalf("CompileMitigation(%s) unexpected error: %v", format, err)
			}
			if !utf8.Valid(res.Body) {
				t.Fatalf("%s emitted invalid UTF-8", format)
			}
			if bytes.IndexByte(res.Body, 0) >= 0 {
				t.Fatalf("%s emitted NUL byte", format)
			}
			body := string(res.Body)
			if strings.Contains(body, "\r") || strings.Contains(body, "\u2028") || strings.Contains(body, "\u2029") {
				t.Fatalf("%s emitted forbidden CR or Unicode line separator", format)
			}
			for _, line := range strings.Split(body, "\n") {
				if strings.TrimSpace(line) == "---" {
					t.Fatalf("%s emitted injected YAML document separator line", format)
				}
			}

			switch format {
			case MitigationFormatNginx:
				if err := checkNginxBracesBalanced(res.Body); err != nil {
					t.Fatalf("nginx unbalanced braces: %v\n%s", err, body)
				}
			case MitigationFormatEnvoy:
				if !strings.Contains(body, "envoy.filters.http.rbac") || !strings.Contains(body, "prod_origin_cluster") {
					t.Fatalf("envoy missing core structure:\n%s", body)
				}
			case MitigationFormatK8sNetPol:
				var currentCIDR string
				inExcept := false
				for _, line := range strings.Split(body, "\n") {
					trimmed := strings.TrimSpace(line)
					switch {
					case strings.HasPrefix(trimmed, "cidr: "):
						currentCIDR = strings.Trim(strings.TrimPrefix(trimmed, "cidr: "), `"`)
						inExcept = false
					case trimmed == "except:":
						inExcept = true
					case trimmed == "ingress:" || trimmed == "egress:" || trimmed == "ports:" ||
						strings.HasPrefix(trimmed, "- ipBlock:") || strings.HasPrefix(trimmed, "- podSelector:") ||
						strings.HasPrefix(trimmed, "- to:") || strings.HasPrefix(trimmed, "- from:"):
						inExcept = false
					case inExcept && strings.HasPrefix(trimmed, "- "):
						entry := strings.Trim(strings.TrimPrefix(trimmed, "- "), `"`)
						pfx, perr := netip.ParsePrefix(entry)
						if perr != nil {
							t.Fatalf("k8s-netpol invalid except CIDR %q: %v", entry, perr)
						}
						if currentCIDR == "0.0.0.0/0" && (!pfx.Addr().Is4() || pfx.Bits() != 32) {
							t.Fatalf("k8s-netpol IPv4 block contaminated with %q", entry)
						}
						if currentCIDR == "::/0" && (!pfx.Addr().Is6() || pfx.Bits() != 128) {
							t.Fatalf("k8s-netpol IPv6 block contaminated with %q", entry)
						}
					}
				}
			case MitigationFormatModSec:
				expectedID := ModSecRuleIDBase
				seen := 0
				for _, line := range strings.Split(body, "\n") {
					trimmed := strings.TrimSpace(line)
					if trimmed == "" || strings.HasPrefix(trimmed, "#") {
						continue
					}
					if !strings.HasPrefix(trimmed, "SecRule ") {
						t.Fatalf("modsec injected non-SecRule line: %q", line)
					}
					wantID := fmt.Sprintf(`"id:%d,`, expectedID)
					if !strings.Contains(trimmed, wantID) {
						t.Fatalf("modsec rule ID non-monotonic: want %s in %q", wantID, line)
					}
					expectedID++
					seen++
				}
				if seen != res.RuleCount {
					t.Fatalf("modsec RuleCount=%d != emitted SecRule count %d", res.RuleCount, seen)
				}
			}
		}
	})
}
