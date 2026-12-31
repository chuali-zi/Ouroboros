package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIWorkflowEndToEnd(t *testing.T) {
	testdata := filepath.Join("..", "..", "internal", "bridge", "testdata")

	// 1. version subcommand
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != 0 {
		t.Fatalf("version exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "ouroboros-bridge v5.3.0") {
		t.Fatalf("unexpected version output: %q", out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-h"}, &out, &errBuf); code != 0 {
		t.Fatalf("help exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "v5.3.0") || !strings.Contains(out.String(), "ouroboros-bridge drift") {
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
