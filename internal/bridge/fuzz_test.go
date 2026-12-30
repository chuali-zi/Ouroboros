package bridge

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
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
