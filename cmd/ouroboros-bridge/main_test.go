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
	if !strings.Contains(out.String(), "ouroboros-bridge v2.0.0") {
		t.Fatalf("unexpected version output: %q", out.String())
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

	// 5. diff -json compares dir1 and dir2
	out.Reset()
	errBuf.Reset()
	code = run([]string{"diff", "-old", dir1, "-new", dir2, "-json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("diff exit=%d stderr=%s", code, errBuf.String())
	}
	var diffObj map[string]any
	if err := json.Unmarshal(out.Bytes(), &diffObj); err != nil {
		t.Fatalf("diff -json invalid JSON: %v\n%s", err, out.String())
	}
	if diffObj["has_changes"] != true {
		t.Fatalf("expected has_changes=true, got %v", diffObj["has_changes"])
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
}

func TestCLIErrorPaths(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"unknown-cmd"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on unknown command, got %d", code)
	}
	if code := run([]string{"compile"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 when compile has no sources, got %d", code)
	}
	if code := run([]string{"diff", "-old", "only-one"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 when diff misses -new, got %d", code)
	}
	if code := run([]string{"feedback"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 when feedback misses -log, got %d", code)
	}
}
