package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/bundle"
)

func TestCLIWorkflowEndToEnd(t *testing.T) {
	testdata := filepath.Join("..", "..", "internal", "bridge", "testdata")

	// 1. version subcommand
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != 0 {
		t.Fatalf("version exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "ouroboros-bridge v7.2.0") {
		t.Fatalf("unexpected version output: %q", out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-h"}, &out, &errBuf); code != 0 {
		t.Fatalf("help exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "v7.2.0") ||
		!strings.Contains(out.String(), "ouroboros-bridge mitigate") ||
		!strings.Contains(out.String(), "ouroboros-bridge drift") ||
		!strings.Contains(out.String(), "ouroboros-bridge sign-bundle") ||
		!strings.Contains(out.String(), "ouroboros-bridge verify-bundle") {
		t.Fatalf("unexpected help output: %q", out.String())
	}

	// 2. compile -strict fails with exit code 3 on fixture containing quarantined placeholder VULN-03
	out.Reset()
	errBuf.Reset()
	strictDir := t.TempDir()
	code := run([]string{
		"compile",
		"-bundle", filepath.Join(testdata, "sample.bundle.json"),
		"-report", filepath.Join(testdata, "sample.defense-report.json"),
		"-out", strictDir,
		"-strict",
	}, &out, &errBuf)
	if code != 3 {
		t.Fatalf("expected exit code 3 for compile -strict on quarantined finding, got %d (stderr=%s)", code, errBuf.String())
	}

	// 3. compile normal emits all 4 artifacts
	out.Reset()
	errBuf.Reset()
	dir1 := t.TempDir()
	code = run([]string{
		"compile",
		"-bundle", filepath.Join(testdata, "sample.bundle.json"),
		"-report", filepath.Join(testdata, "sample.defense-report.json"),
		"-out", dir1,
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("compile exit=%d stderr=%s", code, errBuf.String())
	}
	for _, fname := range []string{"scenario.json", "nginx-defense.conf", "envoy-routes.json", "defense-plan.json"} {
		if _, err := os.Stat(filepath.Join(dir1, fname)); err != nil {
			t.Fatalf("missing compiled artifact %s: %v", fname, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir1, "federation-mesh.json")); !os.IsNotExist(err) {
		t.Fatalf("single-node compile must not emit federation-mesh.json, stat err=%v", err)
	}

	// 3b. preflight validates dir1 via injected edge.LoadPolicyBytes (both text and -json)
	out.Reset()
	errBuf.Reset()
	code = run([]string{"preflight", "-dir", dir1, "-json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("preflight -json exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	var preObj map[string]any
	if err := json.Unmarshal(out.Bytes(), &preObj); err != nil {
		t.Fatalf("preflight -json invalid JSON: %v\n%s", err, out.String())
	}
	if preObj["passed"] != true {
		t.Fatalf("expected preflight passed=true, got %+v", preObj)
	}
	if checks, ok := preObj["checks"].([]any); !ok || len(checks) != 8 {
		t.Fatalf("expected 8 preflight checks, got %v", preObj["checks"])
	}

	// 4. compile generic fixture (no quarantined items -> passes -strict!)
	out.Reset()
	errBuf.Reset()
	dir2 := t.TempDir()
	code = run([]string{
		"compile",
		"-generic", filepath.Join(testdata, "sample.generic.json"),
		"-out", dir2,
		"-strict",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("compile generic -strict exit=%d stderr=%s", code, errBuf.String())
	}

	// 5. diff -retire-out -json compares dir1 and dir2, keeps stdout pure JSON, and writes retire governance
	out.Reset()
	errBuf.Reset()
	retireGov := filepath.Join(t.TempDir(), "retire-governance.json")
	code = run([]string{"diff", "-old", dir1, "-new", dir2, "-retire-out", retireGov, "-json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("diff exit=%d stderr=%s", code, errBuf.String())
	}
	var diffObj map[string]any
	if err := json.Unmarshal(out.Bytes(), &diffObj); err != nil {
		t.Fatalf("diff -retire-out -json must emit pure JSON on stdout: %v\n%s", err, out.String())
	}
	if diffObj["has_changes"] != true {
		t.Fatalf("expected has_changes=true, got %v", diffObj["has_changes"])
	}
	if _, err := os.Stat(retireGov); err != nil {
		t.Fatalf("missing retire governance output %s: %v", retireGov, err)
	}

	// 5b. preflight against dir1 with retireGov MUST FAIL (stale rules still active in dir1)
	out.Reset()
	errBuf.Reset()
	code = run([]string{"preflight", "-dir", dir1, "-governance", retireGov}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 for stale active rules vs retireGov, got %d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	// 5c. recompile dir1 with -governance retireGov -> preflight now PASSES (exit 0)
	out.Reset()
	errBuf.Reset()
	dir1Retired := t.TempDir()
	code = run([]string{
		"compile",
		"-bundle", filepath.Join(testdata, "sample.bundle.json"),
		"-report", filepath.Join(testdata, "sample.defense-report.json"),
		"-governance", retireGov,
		"-out", dir1Retired,
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("compile -governance exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "retired=") {
		t.Fatalf("expected retired count in compile stdout, got %q", out.String())
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"preflight", "-dir", dir1Retired, "-governance", retireGov}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 after recompiling with retireGov, got %d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	// 5d. compile generic -strict with governance retiring GEN-01 MUST NOT return exit 3
	out.Reset()
	errBuf.Reset()
	genGov := filepath.Join(t.TempDir(), "gen-retire.json")
	if err := os.WriteFile(genGov, []byte(`{"items":{"GEN-01":{"status":"fixed"}}}`), 0644); err != nil {
		t.Fatalf("write gen-retire.json: %v", err)
	}
	dir2Retired := t.TempDir()
	code = run([]string{
		"compile",
		"-generic", filepath.Join(testdata, "sample.generic.json"),
		"-governance", genGov,
		"-out", dir2Retired,
		"-strict",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("compile -strict with retired finding must exit 0, got %d stderr=%s", code, errBuf.String())
	}

	// 6. feedback ingests native+OCSF telemetry and updates governance.json
	out.Reset()
	errBuf.Reset()
	fbDir := t.TempDir()
	code = run([]string{
		"feedback",
		"-log", filepath.Join(testdata, "sample.telemetry.jsonl"),
		"-governance", filepath.Join(testdata, "sample.governance.json"),
		"-plan", dir1,
		"-out", fbDir,
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("feedback exit=%d stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(fbDir, "governance-updated.json")); err != nil {
		t.Fatalf("missing governance-updated.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fbDir, "feedback-summary.md")); err != nil {
		t.Fatalf("missing feedback-summary.md: %v", err)
	}

	// 7. compile -nodes emits 5th artifact federation-mesh.json and passes all 8 preflight checks without skipping mesh.
	out.Reset()
	errBuf.Reset()
	meshDir := t.TempDir()
	code = run([]string{
		"compile",
		"-bundle", filepath.Join(testdata, "sample.bundle.json"),
		"-report", filepath.Join(testdata, "sample.defense-report.json"),
		"-nodes", "edge-us-1,edge-eu-1,edge-ap-1",
		"-out", meshDir,
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("compile -nodes exit=%d stderr=%s", code, errBuf.String())
	}
	for _, fname := range []string{"scenario.json", "nginx-defense.conf", "envoy-routes.json", "defense-plan.json", "federation-mesh.json"} {
		if _, err := os.Stat(filepath.Join(meshDir, fname)); err != nil {
			t.Fatalf("missing multi-node artifact %s: %v", fname, err)
		}
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"preflight", "-dir", meshDir, "-json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("preflight multi-node exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	var meshPre map[string]any
	if err := json.Unmarshal(out.Bytes(), &meshPre); err != nil {
		t.Fatalf("preflight multi-node JSON decode: %v", err)
	}
	if meshPre["passed"] != true {
		t.Fatalf("expected multi-node preflight passed=true, got %+v", meshPre)
	}
	checks, _ := meshPre["checks"].([]any)
	if len(checks) != 8 {
		t.Fatalf("expected 8 preflight checks on multi-node dir, got %d", len(checks))
	}
	meshCheck, _ := checks[7].(map[string]any)
	if meshCheck["name"] != "federation_mesh_optional" || meshCheck["passed"] != true || meshCheck["skipped"] == true {
		t.Fatalf("unexpected federation_mesh_optional check: %+v", meshCheck)
	}
}

func TestCLIErrorPaths(t *testing.T) {
	testdata := filepath.Join("..", "..", "internal", "bridge", "testdata")
	var out, errBuf bytes.Buffer
	if code := run([]string{"unknown-cmd"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on unknown command, got %d", code)
	}
	if code := run([]string{"compile"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 when compile has no sources, got %d", code)
	}
	if code := run([]string{"compile", "-generic", filepath.Join(testdata, "sample.generic.json"), "-nodes", "node-a,node-a"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for duplicate -nodes, got %d", code)
	}
	if code := run([]string{"compile", "-generic", filepath.Join(testdata, "sample.generic.json"), "-nodes", "helios-node"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for OpSec-tainted -nodes, got %d", code)
	}
	if code := run([]string{"compile", "-generic", filepath.Join(testdata, "sample.generic.json"), "-nodes", "BadUpper"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for invalid -nodes syntax, got %d", code)
	}
	if code := run([]string{"diff", "-old", "only-one"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 when diff misses -new, got %d", code)
	}
	if code := run([]string{"preflight"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 when preflight misses -dir, got %d", code)
	}
	if code := run([]string{"preflight", "-dir", filepath.Join(t.TempDir(), "does-not-exist")}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 when preflight -dir does not exist, got %d", code)
	}
	if code := run([]string{"feedback"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 when feedback misses -log, got %d", code)
	}
	if code := run([]string{"drift"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 when drift misses -plan/-scenario, got %d", code)
	}
}

func TestCLIDriftSubcommand(t *testing.T) {
	testdata := filepath.Join("..", "..", "internal", "bridge", "testdata")
	var out, errBuf bytes.Buffer

	// Prepare clean generic compiled artifacts (exit 0) and bundle compiled artifacts (exit 1 due to uncovered high findings).
	genDir := t.TempDir()
	if code := run([]string{
		"compile",
		"-generic", filepath.Join(testdata, "sample.generic.json"),
		"-out", genDir,
	}, &out, &errBuf); code != 0 {
		t.Fatalf("compile generic exit=%d stderr=%s", code, errBuf.String())
	}

	bundleDir := t.TempDir()
	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"compile",
		"-bundle", filepath.Join(testdata, "sample.bundle.json"),
		"-report", filepath.Join(testdata, "sample.defense-report.json"),
		"-out", bundleDir,
	}, &out, &errBuf); code != 0 {
		t.Fatalf("compile bundle exit=%d stderr=%s", code, errBuf.String())
	}

	genPlan := filepath.Join(genDir, "defense-plan.json")
	genScenario := filepath.Join(genDir, "scenario.json")
	bundleScenario := filepath.Join(bundleDir, "scenario.json")

	// 1. Clean generic plan -> exit 0 (text and -json, supporting both file and directory -plan).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"drift", "-plan", genDir, "-scenario", genScenario}, &out, &errBuf); code != 0 {
		t.Fatalf("drift clean dir exit=%d want 0 (stdout=%q stderr=%q)", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "OK (no critical drift)") || !strings.Contains(out.String(), "100.00%") {
		t.Fatalf("unexpected drift text output:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"drift", "-plan", genPlan, "-scenario", genScenario, "-json"}, &out, &errBuf); code != 0 {
		t.Fatalf("drift clean -json exit=%d want 0 (stdout=%q stderr=%q)", code, out.String(), errBuf.String())
	}
	var cleanObj map[string]any
	if err := json.Unmarshal(out.Bytes(), &cleanObj); err != nil {
		t.Fatalf("drift -json invalid JSON: %v\n%s", err, out.String())
	}
	if cleanObj["schema_version"] != "ouroboros-drift-v1" || cleanObj["has_critical_drift"] != false || cleanObj["coverage_pct"] != float64(100) {
		t.Fatalf("unexpected clean drift JSON: %+v", cleanObj)
	}

	// 2. Uncovered high-risk findings in bundle plan -> exit 1 (-json + text).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"drift", "-plan", bundleDir, "-scenario", bundleScenario, "-json"}, &out, &errBuf); code != 1 {
		t.Fatalf("drift bundle uncovered exit=%d want 1 (stdout=%q stderr=%q)", code, out.String(), errBuf.String())
	}
	var bundleObj map[string]any
	if err := json.Unmarshal(out.Bytes(), &bundleObj); err != nil {
		t.Fatalf("drift bundle -json invalid JSON: %v\n%s", err, out.String())
	}
	if bundleObj["has_critical_drift"] != true {
		t.Fatalf("expected has_critical_drift=true on bundle plan, got %+v", bundleObj)
	}
	if uncovered, ok := bundleObj["uncovered_endpoints"].([]any); !ok || len(uncovered) != 2 {
		t.Fatalf("expected 2 uncovered endpoints on bundle plan, got %v", bundleObj["uncovered_endpoints"])
	}

	// 3. Stale governance rule on otherwise 100%-covered generic plan -> exit 1.
	staleGov := filepath.Join(t.TempDir(), "stale-gov.json")
	if err := os.WriteFile(staleGov, []byte(`{"items":{"GEN-01":{"status":"fixed"}}}`), 0644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"drift", "-plan", genPlan, "-scenario", genScenario, "-governance", staleGov, "-json"}, &out, &errBuf); code != 1 {
		t.Fatalf("drift stale gov exit=%d want 1 (stdout=%q stderr=%q)", code, out.String(), errBuf.String())
	}
	var staleObj map[string]any
	if err := json.Unmarshal(out.Bytes(), &staleObj); err != nil {
		t.Fatalf("drift stale -json invalid JSON: %v\n%s", err, out.String())
	}
	if staleObj["has_critical_drift"] != true {
		t.Fatalf("expected has_critical_drift=true for stale governance, got %+v", staleObj)
	}
	if stale, ok := staleObj["stale_governance_rules"].([]any); !ok || len(stale) != 1 {
		t.Fatalf("expected 1 stale governance rule, got %v", staleObj["stale_governance_rules"])
	}

	// 4. Exit code 2 for CLI, missing file, symlink, and invalid JSON errors.
	tmp := t.TempDir()
	symPlan := filepath.Join(tmp, "plan-link.json")
	if err := os.Symlink(genPlan, symPlan); err != nil {
		t.Fatal(err)
	}
	symScenario := filepath.Join(tmp, "scenario-link.json")
	if err := os.Symlink(genScenario, symScenario); err != nil {
		t.Fatal(err)
	}
	symGov := filepath.Join(tmp, "gov-link.json")
	if err := os.Symlink(staleGov, symGov); err != nil {
		t.Fatal(err)
	}
	badJSON := filepath.Join(tmp, "bad.json")
	if err := os.WriteFile(badJSON, []byte(`{not-valid-json`), 0644); err != nil {
		t.Fatal(err)
	}

	errCases := []struct {
		name string
		args []string
	}{
		{name: "missing-scenario", args: []string{"drift", "-plan", genPlan}},
		{name: "missing-plan", args: []string{"drift", "-scenario", genScenario}},
		{name: "extra-positional", args: []string{"drift", "-plan", genPlan, "-scenario", genScenario, "extra"}},
		{name: "unknown-flag", args: []string{"drift", "-no-such-flag"}},
		{name: "missing-plan-file", args: []string{"drift", "-plan", filepath.Join(tmp, "nope.json"), "-scenario", genScenario}},
		{name: "symlink-plan", args: []string{"drift", "-plan", symPlan, "-scenario", genScenario}},
		{name: "symlink-scenario", args: []string{"drift", "-plan", genPlan, "-scenario", symScenario}},
		{name: "symlink-gov", args: []string{"drift", "-plan", genPlan, "-scenario", genScenario, "-governance", symGov}},
		{name: "bad-plan-json", args: []string{"drift", "-plan", badJSON, "-scenario", genScenario}},
		{name: "bad-scenario-json", args: []string{"drift", "-plan", genPlan, "-scenario", badJSON}},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			var o, e bytes.Buffer
			if code := run(tc.args, &o, &e); code != 2 {
				t.Fatalf("args=%v got exit=%d want 2 (stdout=%q stderr=%q)", tc.args, code, o.String(), e.String())
			}
		})
	}

	// 5. drift -h returns exit 0.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"drift", "-h"}, &out, &errBuf); code != 0 {
		t.Fatalf("drift -h exit=%d want 0", code)
	}
}

func TestCLISignAndVerifyBundle(t *testing.T) {
	testdata := filepath.Join("..", "..", "internal", "bridge", "testdata")
	tmp := t.TempDir()

	// Compile a real defense-plan.json + scenario.json pair via compile subcommand.
	compiledDir := filepath.Join(tmp, "compiled")
	var out, errBuf bytes.Buffer
	if code := run([]string{
		"compile",
		"-generic", filepath.Join(testdata, "sample.generic.json"),
		"-out", compiledDir,
	}, &out, &errBuf); code != 0 {
		t.Fatalf("compile fixture exit=%d stderr=%s", code, errBuf.String())
	}
	planFile := filepath.Join(compiledDir, "defense-plan.json")
	scenarioFile := filepath.Join(compiledDir, "scenario.json")
	planBytes, err := os.ReadFile(planFile)
	if err != nil {
		t.Fatal(err)
	}

	const secretKey = "ouroboros-v60-bridge-super-secret-hmac-key-material-0123456789"
	const otherKey = "ouroboros-v60-other-valid-hmac-key-material-9876543210abcdef"

	keyPath := filepath.Join(tmp, "bundle.key")
	if err := os.WriteFile(keyPath, []byte(secretKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	otherKeyPath := filepath.Join(tmp, "other.key")
	if err := os.WriteFile(otherKeyPath, []byte(otherKey), 0600); err != nil {
		t.Fatal(err)
	}
	badPermKeyPath := filepath.Join(tmp, "world-readable.key")
	if err := os.WriteFile(badPermKeyPath, []byte(secretKey), 0644); err != nil {
		t.Fatal(err)
	}
	shortKeyPath := filepath.Join(tmp, "short.key")
	if err := os.WriteFile(shortKeyPath, []byte("too-short"), 0600); err != nil {
		t.Fatal(err)
	}

	assertNoKeyLeak := func(t *testing.T, label, stdoutStr, stderrStr string) {
		t.Helper()
		if strings.Contains(stdoutStr, secretKey) || strings.Contains(stderrStr, secretKey) ||
			strings.Contains(stdoutStr, otherKey) || strings.Contains(stderrStr, otherKey) {
			t.Fatalf("%s leaked plaintext key material", label)
		}
	}

	// 1. sign-bundle with directory -plan, -scenario, -issuer, -ttl -> atomic 0644 output file.
	bundleOut := filepath.Join(tmp, "policy.bundle.json")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"sign-bundle",
		"-plan", compiledDir,
		"-scenario", scenarioFile,
		"-key-file", keyPath,
		"-out", bundleOut,
		"-revision", "5",
		"-issuer", "ci-release-pipeline",
		"-ttl", "1h",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("sign-bundle exit=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
	assertNoKeyLeak(t, "sign-bundle file", out.String(), errBuf.String())
	if !strings.Contains(out.String(), "rev=5") || !strings.Contains(out.String(), "issuer=ci-release-pipeline") || !strings.Contains(out.String(), "scenario_world=") {
		t.Fatalf("unexpected sign-bundle summary: %q", out.String())
	}
	info, err := os.Stat(bundleOut)
	if err != nil {
		t.Fatalf("stat bundle output: %v", err)
	}
	if info.Mode().Perm() != 0644 {
		t.Fatalf("bundle output perm=%#o, want 0644", info.Mode().Perm())
	}

	// 2. verify-bundle text mode (exit 0) and -json mode (exit 0) with -min-revision <= 5.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"verify-bundle",
		"-in", bundleOut,
		"-key-file", keyPath,
		"-min-revision", "5",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("verify-bundle text exit=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
	assertNoKeyLeak(t, "verify-bundle text", out.String(), errBuf.String())
	if !strings.Contains(out.String(), "OK") || !strings.Contains(out.String(), "rev=5") || !strings.Contains(out.String(), "scenario_world=") {
		t.Fatalf("unexpected verify-bundle text: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"verify-bundle",
		"-in", bundleOut,
		"-key-file", keyPath,
		"-min-revision", "3",
		"-json",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("verify-bundle -json exit=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
	assertNoKeyLeak(t, "verify-bundle -json", out.String(), errBuf.String())
	var verRep verifyBundleOutput
	if err := json.Unmarshal(out.Bytes(), &verRep); err != nil {
		t.Fatalf("verify-bundle -json decode: %v\nraw=%s", err, out.String())
	}
	if !verRep.Valid || verRep.SchemaVersion != bundle.SchemaVersion || verRep.Revision != 5 ||
		verRep.Issuer != "ci-release-pipeline" || !verRep.HasExpiry || !verRep.HasScenario ||
		verRep.ScenarioWorldID == "" || verRep.KeyID != bundle.KeyID([]byte(secretKey)) {
		t.Fatalf("unexpected verify-bundle JSON report: %+v", verRep)
	}

	// 3. sign-bundle with file -plan (no scenario, default issuer, no ttl) and -out - (pure bundle JSON on stdout).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"sign-bundle",
		"-plan", planFile,
		"-key-file", keyPath,
		"-out", "-",
		"-revision", "1",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("sign-bundle -out - exit=%d stderr=%q", code, errBuf.String())
	}
	assertNoKeyLeak(t, "sign-bundle stdout", out.String(), errBuf.String())
	stdoutBundlePath := filepath.Join(tmp, "stdout.bundle.json")
	if err := os.WriteFile(stdoutBundlePath, out.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"verify-bundle",
		"-in", stdoutBundlePath,
		"-key-file", keyPath,
		"-json",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("verify stdout bundle exit=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
	var stdRep verifyBundleOutput
	if err := json.Unmarshal(out.Bytes(), &stdRep); err != nil {
		t.Fatalf("unmarshal stdout verify report: %v", err)
	}
	if !stdRep.Valid || stdRep.Revision != 1 || stdRep.Issuer != "ouroboros-bridge" || stdRep.HasExpiry || stdRep.HasScenario {
		t.Fatalf("unexpected stdout bundle verify report: %+v", stdRep)
	}

	// 4. verify-bundle exit code 1 cases (tampered signature, digest mismatch, wrong key, expired, future, rollback, invalid payloads).
	rawSigned, err := os.ReadFile(bundleOut)
	if err != nil {
		t.Fatal(err)
	}

	// 4a. Tampered signature_hex -> exit 1 (signature_invalid).
	var bObj bundle.Bundle
	if err := json.Unmarshal(rawSigned, &bObj); err != nil {
		t.Fatal(err)
	}
	tamperedSig := bObj
	if tamperedSig.SignatureHex[0] == 'a' {
		tamperedSig.SignatureHex = "b" + tamperedSig.SignatureHex[1:]
	} else {
		tamperedSig.SignatureHex = "a" + tamperedSig.SignatureHex[1:]
	}
	tamperedSigPath := filepath.Join(tmp, "tampered-sig.bundle.json")
	tamperedSigBytes, _ := json.Marshal(tamperedSig)
	if err := os.WriteFile(tamperedSigPath, tamperedSigBytes, 0644); err != nil {
		t.Fatal(err)
	}

	// 4b. Tampered policy_b64 (signature still matches metadata, SHA-256 fails) -> exit 1 (digest_mismatch).
	tamperedPayload := bObj
	tamperedPayload.PolicyB64 = base64.StdEncoding.EncodeToString([]byte(`{"tampered":true}`))
	tamperedPayloadPath := filepath.Join(tmp, "tampered-payload.bundle.json")
	tamperedPayloadBytes, _ := json.Marshal(tamperedPayload)
	if err := os.WriteFile(tamperedPayloadPath, tamperedPayloadBytes, 0644); err != nil {
		t.Fatal(err)
	}

	// 4c. Expired bundle (issued 2h ago, TTL 1h -> expired 1h ago, well past 30s skew) -> exit 1 (expired).
	_, expiredRaw, err := bundle.Sign(planBytes, []byte(secretKey), bundle.SignOptions{
		Revision: 6,
		IssuedAt: time.Now().UTC().Add(-2 * time.Hour),
		TTL:      time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	expiredPath := filepath.Join(tmp, "expired.bundle.json")
	if err := os.WriteFile(expiredPath, expiredRaw, 0644); err != nil {
		t.Fatal(err)
	}

	// 4d. Future-issued bundle (issued 10m in future beyond 30s skew) -> exit 1 (expired).
	_, futureRaw, err := bundle.Sign(planBytes, []byte(secretKey), bundle.SignOptions{
		Revision: 7,
		IssuedAt: time.Now().UTC().Add(10 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	futurePath := filepath.Join(tmp, "future.bundle.json")
	if err := os.WriteFile(futurePath, futureRaw, 0644); err != nil {
		t.Fatal(err)
	}

	// 4e. Corrupt JSON -> exit 1 (invalid_bundle).
	corruptPath := filepath.Join(tmp, "corrupt.bundle.json")
	if err := os.WriteFile(corruptPath, []byte(`{corrupt`), 0644); err != nil {
		t.Fatal(err)
	}

	// 4f. Validly signed bundle carrying invalid defense-plan.json -> exit 1 (invalid_policy).
	_, badPolRaw, err := bundle.Sign([]byte(`{"not":"a valid defense plan"}`), []byte(secretKey), bundle.SignOptions{
		Revision: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	badPolPath := filepath.Join(tmp, "bad-policy.bundle.json")
	if err := os.WriteFile(badPolPath, badPolRaw, 0644); err != nil {
		t.Fatal(err)
	}

	// 4g. Validly signed bundle carrying valid defense-plan.json + invalid scenario.json -> exit 1 (invalid_scenario).
	_, badScenRaw, err := bundle.Sign(planBytes, []byte(secretKey), bundle.SignOptions{
		Revision:      9,
		ScenarioBytes: []byte(`{"not":"a valid scenario"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	badScenPath := filepath.Join(tmp, "bad-scenario.bundle.json")
	if err := os.WriteFile(badScenPath, badScenRaw, 0644); err != nil {
		t.Fatal(err)
	}

	verifyExit1Cases := []struct {
		name     string
		args     []string
		wantCode string
	}{
		{name: "tampered-sig", args: []string{"verify-bundle", "-in", tamperedSigPath, "-key-file", keyPath}, wantCode: "signature_invalid"},
		{name: "tampered-payload", args: []string{"verify-bundle", "-in", tamperedPayloadPath, "-key-file", keyPath}, wantCode: "digest_mismatch"},
		{name: "wrong-key", args: []string{"verify-bundle", "-in", bundleOut, "-key-file", otherKeyPath}, wantCode: "signature_invalid"},
		{name: "expired", args: []string{"verify-bundle", "-in", expiredPath, "-key-file", keyPath}, wantCode: "expired"},
		{name: "future-issued", args: []string{"verify-bundle", "-in", futurePath, "-key-file", keyPath}, wantCode: "expired"},
		{name: "rollback", args: []string{"verify-bundle", "-in", bundleOut, "-key-file", keyPath, "-min-revision", "6"}, wantCode: "rollback"},
		{name: "corrupt-json", args: []string{"verify-bundle", "-in", corruptPath, "-key-file", keyPath}, wantCode: "invalid_bundle"},
		{name: "invalid-policy-payload", args: []string{"verify-bundle", "-in", badPolPath, "-key-file", keyPath}, wantCode: "invalid_policy"},
		{name: "invalid-scenario-payload", args: []string{"verify-bundle", "-in", badScenPath, "-key-file", keyPath}, wantCode: "invalid_scenario"},
	}
	for _, tc := range verifyExit1Cases {
		t.Run("verify-exit1-"+tc.name, func(t *testing.T) {
			// Text mode
			var o, e bytes.Buffer
			if code := run(tc.args, &o, &e); code != 1 {
				t.Fatalf("text args=%v got exit=%d want 1 (stdout=%q stderr=%q)", tc.args, code, o.String(), e.String())
			}
			assertNoKeyLeak(t, tc.name+" text", o.String(), e.String())
			if e.Len() == 0 {
				t.Fatalf("expected stderr explanation for %s", tc.name)
			}

			// JSON mode
			o.Reset()
			e.Reset()
			jsonArgs := append(append([]string(nil), tc.args...), "-json")
			if code := run(jsonArgs, &o, &e); code != 1 {
				t.Fatalf("json args=%v got exit=%d want 1 (stdout=%q stderr=%q)", jsonArgs, code, o.String(), e.String())
			}
			assertNoKeyLeak(t, tc.name+" json", o.String(), e.String())
			var rep verifyBundleOutput
			if err := json.Unmarshal(o.Bytes(), &rep); err != nil {
				t.Fatalf("json decode for %s failed: %v\nraw=%s", tc.name, err, o.String())
			}
			if rep.Valid || rep.ErrorCode != tc.wantCode || rep.Error == "" {
				t.Fatalf("json report for %s = %+v, want valid=false error_code=%q", tc.name, rep, tc.wantCode)
			}
		})
	}

	// 5. Symlinks and invalid files for exit code 2 tests.
	symPlan := filepath.Join(tmp, "plan.link.json")
	if err := os.Symlink(planFile, symPlan); err != nil {
		t.Fatal(err)
	}
	dirWithSymPlan := filepath.Join(tmp, "dir-sym-plan")
	if err := os.MkdirAll(dirWithSymPlan, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(planFile, filepath.Join(dirWithSymPlan, "defense-plan.json")); err != nil {
		t.Fatal(err)
	}
	symScenario := filepath.Join(tmp, "scenario.link.json")
	if err := os.Symlink(scenarioFile, symScenario); err != nil {
		t.Fatal(err)
	}
	symKey := filepath.Join(tmp, "key.link")
	if err := os.Symlink(keyPath, symKey); err != nil {
		t.Fatal(err)
	}
	symBundle := filepath.Join(tmp, "bundle.link.json")
	if err := os.Symlink(bundleOut, symBundle); err != nil {
		t.Fatal(err)
	}
	outVictim := filepath.Join(tmp, "victim.txt")
	if err := os.WriteFile(outVictim, []byte("untouched"), 0644); err != nil {
		t.Fatal(err)
	}
	symOut := filepath.Join(tmp, "out.link.json")
	if err := os.Symlink(outVictim, symOut); err != nil {
		t.Fatal(err)
	}
	badJSON := filepath.Join(tmp, "bad.json")
	if err := os.WriteFile(badJSON, []byte(`{"broken":true}`), 0644); err != nil {
		t.Fatal(err)
	}

	verifyExit2Cases := []struct {
		name string
		args []string
	}{
		{name: "missing-all", args: []string{"verify-bundle"}},
		{name: "missing-in", args: []string{"verify-bundle", "-key-file", keyPath}},
		{name: "missing-key-file", args: []string{"verify-bundle", "-in", bundleOut}},
		{name: "extra-positional", args: []string{"verify-bundle", "-in", bundleOut, "-key-file", keyPath, "extra"}},
		{name: "unknown-flag", args: []string{"verify-bundle", "-no-such-flag"}},
		{name: "missing-bundle-file", args: []string{"verify-bundle", "-in", filepath.Join(tmp, "nope.json"), "-key-file", keyPath}},
		{name: "symlink-bundle-file", args: []string{"verify-bundle", "-in", symBundle, "-key-file", keyPath}},
		{name: "dir-as-bundle", args: []string{"verify-bundle", "-in", compiledDir, "-key-file", keyPath}},
		{name: "missing-key-file-disk", args: []string{"verify-bundle", "-in", bundleOut, "-key-file", filepath.Join(tmp, "nope.key")}},
		{name: "symlink-key-file", args: []string{"verify-bundle", "-in", bundleOut, "-key-file", symKey}},
		{name: "0644-key-file", args: []string{"verify-bundle", "-in", bundleOut, "-key-file", badPermKeyPath}},
		{name: "short-key-file", args: []string{"verify-bundle", "-in", bundleOut, "-key-file", shortKeyPath}},
	}
	for _, tc := range verifyExit2Cases {
		t.Run("verify-exit2-"+tc.name, func(t *testing.T) {
			var o, e bytes.Buffer
			if code := run(tc.args, &o, &e); code != 2 {
				t.Fatalf("args=%v got exit=%d want 2 (stdout=%q stderr=%q)", tc.args, code, o.String(), e.String())
			}
			assertNoKeyLeak(t, "verify-exit2-"+tc.name, o.String(), e.String())
		})
	}

	signExit2Cases := []struct {
		name string
		args []string
	}{
		{name: "missing-all", args: []string{"sign-bundle"}},
		{name: "missing-plan", args: []string{"sign-bundle", "-key-file", keyPath, "-out", filepath.Join(tmp, "x.json"), "-revision", "1"}},
		{name: "missing-key", args: []string{"sign-bundle", "-plan", planFile, "-out", filepath.Join(tmp, "x.json"), "-revision", "1"}},
		{name: "missing-out", args: []string{"sign-bundle", "-plan", planFile, "-key-file", keyPath, "-revision", "1"}},
		{name: "missing-revision", args: []string{"sign-bundle", "-plan", planFile, "-key-file", keyPath, "-out", filepath.Join(tmp, "x.json")}},
		{name: "zero-revision", args: []string{"sign-bundle", "-plan", planFile, "-key-file", keyPath, "-out", filepath.Join(tmp, "x.json"), "-revision", "0"}},
		{name: "negative-ttl", args: []string{"sign-bundle", "-plan", planFile, "-key-file", keyPath, "-out", filepath.Join(tmp, "x.json"), "-revision", "1", "-ttl", "-5m"}},
		{name: "subsecond-ttl", args: []string{"sign-bundle", "-plan", planFile, "-key-file", keyPath, "-out", filepath.Join(tmp, "x.json"), "-revision", "1", "-ttl", "500ms"}},
		{name: "extra-positional", args: []string{"sign-bundle", "-plan", planFile, "-key-file", keyPath, "-out", "-", "-revision", "1", "extra"}},
		{name: "unknown-flag", args: []string{"sign-bundle", "-bogus"}},
		{name: "symlink-plan", args: []string{"sign-bundle", "-plan", symPlan, "-key-file", keyPath, "-out", "-", "-revision", "1"}},
		{name: "dir-with-symlink-plan", args: []string{"sign-bundle", "-plan", dirWithSymPlan, "-key-file", keyPath, "-out", "-", "-revision", "1"}},
		{name: "invalid-policy", args: []string{"sign-bundle", "-plan", badJSON, "-key-file", keyPath, "-out", "-", "-revision", "1"}},
		{name: "symlink-scenario", args: []string{"sign-bundle", "-plan", planFile, "-scenario", symScenario, "-key-file", keyPath, "-out", "-", "-revision", "1"}},
		{name: "invalid-scenario", args: []string{"sign-bundle", "-plan", planFile, "-scenario", badJSON, "-key-file", keyPath, "-out", "-", "-revision", "1"}},
		{name: "0644-key", args: []string{"sign-bundle", "-plan", planFile, "-key-file", badPermKeyPath, "-out", "-", "-revision", "1"}},
		{name: "symlink-key", args: []string{"sign-bundle", "-plan", planFile, "-key-file", symKey, "-out", "-", "-revision", "1"}},
		{name: "short-key", args: []string{"sign-bundle", "-plan", planFile, "-key-file", shortKeyPath, "-out", "-", "-revision", "1"}},
		{name: "symlink-out", args: []string{"sign-bundle", "-plan", planFile, "-key-file", keyPath, "-out", symOut, "-revision", "1"}},
		{name: "dir-out", args: []string{"sign-bundle", "-plan", planFile, "-key-file", keyPath, "-out", compiledDir, "-revision", "1"}},
		{name: "blank-issuer", args: []string{"sign-bundle", "-plan", planFile, "-key-file", keyPath, "-out", "-", "-revision", "1", "-issuer", "   "}},
	}
	for _, tc := range signExit2Cases {
		t.Run("sign-exit2-"+tc.name, func(t *testing.T) {
			var o, e bytes.Buffer
			if code := run(tc.args, &o, &e); code != 2 {
				t.Fatalf("args=%v got exit=%d want 2 (stdout=%q stderr=%q)", tc.args, code, o.String(), e.String())
			}
			assertNoKeyLeak(t, "sign-exit2-"+tc.name, o.String(), e.String())
		})
	}
	if rawVictim, err := os.ReadFile(outVictim); err != nil || string(rawVictim) != "untouched" {
		t.Fatalf("symlink -out target modified: err=%v content=%q", err, string(rawVictim))
	}

	// 6. Help flags return exit 0.
	for _, sub := range []string{"sign-bundle", "verify-bundle", "mitigate"} {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{sub, "-h"}, &out, &errBuf); code != 0 {
			t.Fatalf("%s -h exit=%d want 0", sub, code)
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("simulated write failure")
}

func TestCLIMitigateEndToEnd(t *testing.T) {
	testdata := filepath.Join("..", "..", "internal", "bridge", "testdata")
	tmp := t.TempDir()

	// Compile fixtures into a defense-plan.json directory first.
	compiledDir := filepath.Join(tmp, "compiled")
	var out, errBuf bytes.Buffer
	code := run([]string{
		"compile",
		"-bundle", filepath.Join(testdata, "sample.bundle.json"),
		"-report", filepath.Join(testdata, "sample.defense-report.json"),
		"-out", compiledDir,
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("compile exit=%d stderr=%s", code, errBuf.String())
	}
	planFile := filepath.Join(compiledDir, "defense-plan.json")

	// Create an ouroboros-ioc-v1 verdicts file with IPv4, IPv6, L1 (skipped), and honeytoken_id.
	iocsFile := filepath.Join(tmp, "iocs.json")
	iocsPayload := `{
		"schema_version": "ouroboros-ioc-v1",
		"items": [
			{"type": "ipv4", "value": "198.51.100.10", "recommended_tier": "L4", "action": "contain"},
			{"type": "ipv6", "value": "2001:db8::42", "recommended_tier": "L3", "action": "shadow_divert"},
			{"type": "ipv4", "value": "198.51.100.250", "recommended_tier": "L1", "action": "observe"},
			{"type": "honeytoken_id", "value": "hlk_cli_redeemed_01", "recommended_tier": "L3", "action": "shadow_divert"}
		]
	}`
	if err := os.WriteFile(iocsFile, []byte(iocsPayload), 0644); err != nil {
		t.Fatal(err)
	}

	// 1. All 4 formats to stdout (-out -) with verdicts IOCs + custom upstream & namespace.
	formatChecks := []struct {
		format string
		wants  []string
		forbid []string
	}{
		{
			format: "nginx",
			wants: []string{
				"geo $remote_addr $ouroboros_blocked_ip {",
				"198.51.100.10/32 1;",
				"2001:db8::42/128 1;",
				`"~*hlk_cli_redeemed_01" 1;`,
				"server decoy.internal:8443 max_fails=3 fail_timeout=5s;",
				"location = /catalog/search/4 {",
				"proxy_pass http://ouroboros_decoy_upstream;",
			},
			forbid: []string{"198.51.100.250", "/wp-admin/admin-ajax.php"},
		},
		{
			format: "envoy",
			wants: []string{
				"envoy.filters.http.rbac",
				"action: DENY",
				`address_prefix: "198.51.100.10"`,
				"prefix_len: 32",
				`address_prefix: "2001:db8::42"`,
				"prefix_len: 128",
				`contains: "hlk_cli_redeemed_01"`,
				`path: "/catalog/search/4"`,
				`cluster: "ouroboros_decoy_upstream"`,
				`cluster: "prod_origin_cluster"`,
				`address: "decoy.internal"`,
				"port_value: 8443",
			},
			forbid: []string{"198.51.100.250", "/wp-admin/admin-ajax.php"},
		},
		{
			format: "k8s-netpol",
			wants: []string{
				"apiVersion: networking.k8s.io/v1",
				"kind: NetworkPolicy",
				`namespace: "edge-ops"`,
				`cidr: "0.0.0.0/0"`,
				`"198.51.100.10/32"`,
				`cidr: "::/0"`,
				`"2001:db8::42/128"`,
				`"169.254.169.254/32"`,
				"port: 53",
				"podSelector: {}",
			},
			forbid: []string{"198.51.100.250"},
		},
		{
			format: "modsec",
			wants: []string{
				`SecRule REMOTE_ADDR "@ipMatch 198.51.100.10/32" "id:9900001,`,
				`SecRule REMOTE_ADDR "@ipMatch 2001:db8::42/128" "id:9900002,`,
				`SecRule REQUEST_URI "@beginsWith /catalog/search/4"`,
				`@contains hlk_cli_redeemed_01`,
			},
			forbid: []string{"198.51.100.250", "/wp-admin/admin-ajax.php"},
		},
	}

	for _, fc := range formatChecks {
		t.Run("stdout-"+fc.format, func(t *testing.T) {
			var o, e bytes.Buffer
			code := run([]string{
				"mitigate",
				"-in", planFile,
				"-format", fc.format,
				"-verdicts", iocsFile,
				"-decoy-upstream", "decoy.internal:8443",
				"-namespace", "edge-ops",
				"-out", "-",
			}, &o, &e)
			if code != 0 {
				t.Fatalf("mitigate %s stdout exit=%d stderr=%s", fc.format, code, e.String())
			}
			body := o.String()
			for _, w := range fc.wants {
				if !strings.Contains(body, w) {
					t.Errorf("mitigate %s stdout missing %q:\n%s", fc.format, w, body)
				}
			}
			for _, f := range fc.forbid {
				if strings.Contains(body, f) {
					t.Errorf("mitigate %s stdout leaked %q:\n%s", fc.format, f, body)
				}
			}
		})
	}

	// 2. Write to -out file from raw pentest bundle and from compiled directory.
	outNginx := filepath.Join(tmp, "out", "mitigate.conf")
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"mitigate",
		"-in", filepath.Join(testdata, "sample.bundle.json"),
		"-format", "nginx",
		"-verdicts", iocsFile,
		"-out", outNginx,
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("mitigate -out file exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Compiled nginx mitigation") || !strings.Contains(out.String(), outNginx) {
		t.Fatalf("unexpected stdout summary for -out file: %q", out.String())
	}
	diskBytes, err := os.ReadFile(outNginx)
	if err != nil || !strings.Contains(string(diskBytes), "198.51.100.10/32 1;") || strings.Contains(string(diskBytes), "/wp-admin/admin-ajax.php") {
		t.Fatalf("unexpected written nginx file: err=%v\n%s", err, string(diskBytes))
	}

	// Compiled directory as -in also succeeds.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"mitigate", "-in", compiledDir, "-format", "modsec"}, &out, &errBuf); code != 0 {
		t.Fatalf("mitigate with compiled dir -in exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "id:9900001") {
		t.Fatalf("expected modsec output from compiled dir, got:\n%s", out.String())
	}

	// 3. Exit code 2 cases: invalid flags, format, upstream, namespace, missing/symlink/bad inputs.
	badJSON := filepath.Join(tmp, "bad.json")
	if err := os.WriteFile(badJSON, []byte(`{broken`), 0644); err != nil {
		t.Fatal(err)
	}
	symIn := filepath.Join(tmp, "sym-in.json")
	if err := os.Symlink(planFile, symIn); err != nil {
		t.Fatal(err)
	}
	symVerdicts := filepath.Join(tmp, "sym-verdicts.json")
	if err := os.Symlink(iocsFile, symVerdicts); err != nil {
		t.Fatal(err)
	}

	exit2Cases := []struct {
		name string
		args []string
	}{
		{name: "missing-all", args: []string{"mitigate"}},
		{name: "missing-in", args: []string{"mitigate", "-format", "nginx"}},
		{name: "missing-format", args: []string{"mitigate", "-in", planFile}},
		{name: "unknown-flag", args: []string{"mitigate", "-bogus"}},
		{name: "extra-positional", args: []string{"mitigate", "-in", planFile, "-format", "nginx", "extra"}},
		{name: "invalid-format", args: []string{"mitigate", "-in", planFile, "-format", "iptables"}},
		{name: "invalid-format-newline", args: []string{"mitigate", "-in", planFile, "-format", "nginx\n"}},
		{name: "invalid-upstream-host", args: []string{"mitigate", "-in", planFile, "-format", "nginx", "-decoy-upstream", "badhost"}},
		{name: "invalid-upstream-port0", args: []string{"mitigate", "-in", planFile, "-format", "nginx", "-decoy-upstream", "127.0.0.1:0"}},
		{name: "invalid-upstream-port-high", args: []string{"mitigate", "-in", planFile, "-format", "nginx", "-decoy-upstream", "127.0.0.1:70000"}},
		{name: "invalid-upstream-inject", args: []string{"mitigate", "-in", planFile, "-format", "nginx", "-decoy-upstream", "127.0.0.1:8080;evil"}},
		{name: "empty-upstream-explicit", args: []string{"mitigate", "-in", planFile, "-format", "nginx", "-decoy-upstream", ""}},
		{name: "invalid-namespace-upper", args: []string{"mitigate", "-in", planFile, "-format", "k8s-netpol", "-namespace", "Prod"}},
		{name: "invalid-namespace-inject", args: []string{"mitigate", "-in", planFile, "-format", "k8s-netpol", "-namespace", "default\n---\nkind: Secret"}},
		{name: "empty-namespace-explicit", args: []string{"mitigate", "-in", planFile, "-format", "k8s-netpol", "-namespace", ""}},
		{name: "missing-in-file", args: []string{"mitigate", "-in", filepath.Join(tmp, "nope.json"), "-format", "nginx"}},
		{name: "symlink-in", args: []string{"mitigate", "-in", symIn, "-format", "nginx"}},
		{name: "bad-json-in", args: []string{"mitigate", "-in", badJSON, "-format", "nginx"}},
		{name: "symlink-verdicts", args: []string{"mitigate", "-in", planFile, "-format", "nginx", "-verdicts", symVerdicts}},
		{name: "bad-json-verdicts", args: []string{"mitigate", "-in", planFile, "-format", "nginx", "-verdicts", badJSON}},
	}
	for _, tc := range exit2Cases {
		t.Run("exit2-"+tc.name, func(t *testing.T) {
			var o, e bytes.Buffer
			if code := run(tc.args, &o, &e); code != 2 {
				t.Fatalf("args=%v got exit=%d want 2 (stdout=%q stderr=%q)", tc.args, code, o.String(), e.String())
			}
		})
	}

	// 4. Exit code 1 cases: write I/O errors (symlink -out, directory -out, file-as-parent -out, stdout write failure).
	victim := filepath.Join(tmp, "victim.conf")
	if err := os.WriteFile(victim, []byte("untouched"), 0644); err != nil {
		t.Fatal(err)
	}
	symOut := filepath.Join(tmp, "sym-out.conf")
	if err := os.Symlink(victim, symOut); err != nil {
		t.Fatal(err)
	}

	exit1Cases := []struct {
		name string
		args []string
	}{
		{name: "symlink-out", args: []string{"mitigate", "-in", planFile, "-format", "nginx", "-out", symOut}},
		{name: "dir-out", args: []string{"mitigate", "-in", planFile, "-format", "nginx", "-out", compiledDir}},
		{name: "file-parent-out", args: []string{"mitigate", "-in", planFile, "-format", "nginx", "-out", filepath.Join(victim, "child.conf")}},
	}
	for _, tc := range exit1Cases {
		t.Run("exit1-"+tc.name, func(t *testing.T) {
			var o, e bytes.Buffer
			if code := run(tc.args, &o, &e); code != 1 {
				t.Fatalf("args=%v got exit=%d want 1 (stdout=%q stderr=%q)", tc.args, code, o.String(), e.String())
			}
		})
	}
	if rawVictim, err := os.ReadFile(victim); err != nil || string(rawVictim) != "untouched" {
		t.Fatalf("symlink -out modified victim: err=%v content=%q", err, string(rawVictim))
	}

	// Failing stdout writer also returns exit code 1.
	errBuf.Reset()
	if code := run([]string{"mitigate", "-in", planFile, "-format", "nginx", "-out", "-"}, failingWriter{}, &errBuf); code != 1 {
		t.Fatalf("failing stdout writer got exit=%d want 1 (stderr=%q)", code, errBuf.String())
	}
}
