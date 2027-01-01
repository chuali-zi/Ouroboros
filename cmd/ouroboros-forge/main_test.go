package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/canary"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestCLIWorkflowEndToEnd(t *testing.T) {
	testdata := filepath.Join("..", "..", "internal", "forge", "testdata")

	// 1. version subcommand
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("version exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "ouroboros-forge v8.1.0") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	// 2. help output returns exit 0
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-h"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("help exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "v8.1.0") || !strings.Contains(out.String(), "ouroboros-forge compile") || !strings.Contains(out.String(), "ouroboros-forge canary") {
		t.Fatalf("unexpected help output: %q", out.String())
	}

	// 3. compile OpenAPI 3 fixture to a new file (atomic O_EXCL 0644)
	tmpDir := t.TempDir()
	outFile := filepath.Join(tmpDir, "novapay-scenario.json")
	out.Reset()
	errBuf.Reset()
	code := run([]string{
		"compile",
		"-input", filepath.Join(testdata, "sample-openapi3.json"),
		"-out", outFile,
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("compile openapi3 exit=%d stderr=%s", code, errBuf.String())
	}
	rawScenario, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read written scenario: %v", err)
	}
	w, err := scene.Compile(rawScenario)
	if err != nil {
		t.Fatalf("scene.Compile written file: %v", err)
	}
	if w.Domain() != "api.novapay.internal" {
		t.Fatalf("domain=%q, want api.novapay.internal", w.Domain())
	}

	// 4. Atomic O_EXCL: compiling again to the same file MUST fail with exit code 1 and NOT overwrite!
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"compile",
		"-input", filepath.Join(testdata, "sample-swagger2.json"),
		"-out", outFile,
	}, nil, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 on existing output file (O_EXCL), got %d (stderr=%s)", code, errBuf.String())
	}
	afterBytes, err := os.ReadFile(outFile)
	if err != nil || !bytes.Equal(rawScenario, afterBytes) {
		t.Fatal("existing output file was modified despite O_EXCL")
	}

	// 5. compile Swagger 2 to stdout (-out -) with custom flags
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"compile",
		"-input", filepath.Join(testdata, "sample-swagger2.json"),
		"-format", "swagger",
		"-domain", "edge.kestrel.internal",
		"-product", "Kestrel Fulfillment Edge",
		"-org", "Kestrel Supply Chain",
		"-cookie-name", "kst_sid",
		"-token-prefix", "kst",
		"-server-header", "envoy/1.30.1",
		"-seed", "424242",
		"-deep-loop-depth", "5",
		"-max-lures", "6",
		"-enable-org-mesh",
		"-out", "-",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("compile stdout exit=%d stderr=%s", code, errBuf.String())
	}
	w2, err := scene.Compile(out.Bytes())
	if err != nil {
		t.Fatalf("scene.Compile stdout output: %v\n%s", err, out.String())
	}
	if w2.Domain() != "edge.kestrel.internal" || w2.Seed() != 424242 || w2.DeepLoopDepth() != 5 || len(w2.CustomLures()) != 6 {
		t.Fatalf("unexpected compiled stdout world: domain=%s seed=%d depth=%d lures=%d",
			w2.Domain(), w2.Seed(), w2.DeepLoopDepth(), len(w2.CustomLures()))
	}
	if !w2.OrgMeshEnabled() {
		t.Fatal("expected OrgMeshEnabled=true on stdout scenario")
	}

	// 6. compile from stdin (-input -) to stdout (-out -)
	routesBytes, err := os.ReadFile(filepath.Join(testdata, "sample-routes.txt"))
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"compile",
		"-input", "-",
		"-format", "routes",
		"-out", "-",
	}, bytes.NewReader(routesBytes), &out, &errBuf)
	if code != 0 {
		t.Fatalf("compile stdin->stdout exit=%d stderr=%s", code, errBuf.String())
	}
	if _, err := scene.Compile(out.Bytes()); err != nil {
		t.Fatalf("scene.Compile stdin->stdout: %v", err)
	}

	// 7. inspect -json
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"inspect",
		"-input", filepath.Join(testdata, "sample-openapi3.json"),
		"-json",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("inspect -json exit=%d stderr=%s", code, errBuf.String())
	}
	var insp inspectOutput
	if err := json.Unmarshal(out.Bytes(), &insp); err != nil {
		t.Fatalf("decode inspect -json: %v\n%s", err, out.String())
	}
	if insp.Format != "openapi" || insp.SpecVersion != "3.0.3" || insp.EndpointsCount == 0 || insp.EndpointsCount != len(insp.Endpoints) {
		t.Fatalf("unexpected inspect -json output: %+v", insp)
	}

	// 8. inspect text from stdin
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"inspect",
		"-input", "-",
	}, bytes.NewReader(routesBytes), &out, &errBuf)
	if code != 0 {
		t.Fatalf("inspect text exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Format: routes") || !strings.Contains(out.String(), "Endpoints (") {
		t.Fatalf("unexpected inspect text output:\n%s", out.String())
	}

	// 9. compile HAR 1.2 and Access Log fixtures to files and verify inspect + diff (exit 0 and 1).
	harScenario := filepath.Join(tmpDir, "har-scenario.json")
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"compile",
		"-input", filepath.Join(testdata, "sample.har"),
		"-out", harScenario,
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("compile har exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Forged har") {
		t.Fatalf("unexpected har compile output: %q", out.String())
	}

	logScenario := filepath.Join(tmpDir, "accesslog-scenario.json")
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"compile",
		"-input", filepath.Join(testdata, "sample-access.log"),
		"-out", logScenario,
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("compile accesslog exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Forged accesslog") {
		t.Fatalf("unexpected accesslog compile output: %q", out.String())
	}

	// 9b. inspect HAR with -json
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"inspect",
		"-input", filepath.Join(testdata, "sample.har"),
		"-format", "har",
		"-json",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("inspect har -json exit=%d stderr=%s", code, errBuf.String())
	}
	var harInsp inspectOutput
	if err := json.Unmarshal(out.Bytes(), &harInsp); err != nil {
		t.Fatalf("decode har inspect JSON: %v", err)
	}
	if harInsp.Format != "har" || harInsp.EndpointsCount == 0 {
		t.Fatalf("unexpected har inspect output: %+v", harInsp)
	}

	// 10. diff identical scenarios -> exit 0
	out.Reset()
	errBuf.Reset()
	code = run([]string{"diff", "-old", harScenario, "-new", harScenario}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("diff identical exit=%d want 0 (stdout=%q stderr=%q)", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "No semantic changes detected") {
		t.Fatalf("unexpected identical diff text:\n%s", out.String())
	}

	// 11. diff distinct scenarios -> exit 1 (both text and -json)
	out.Reset()
	errBuf.Reset()
	code = run([]string{"diff", "-old", harScenario, "-new", logScenario}, nil, &out, &errBuf)
	if code != 1 {
		t.Fatalf("diff changed text exit=%d want 1 (stdout=%q stderr=%q)", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "Scenario Diff:") || !strings.Contains(out.String(), "Metadata domain") {
		t.Fatalf("unexpected changed diff text:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"diff", "-old", harScenario, "-new", logScenario, "-json"}, nil, &out, &errBuf)
	if code != 1 {
		t.Fatalf("diff changed -json exit=%d want 1 (stdout=%q stderr=%q)", code, out.String(), errBuf.String())
	}
	var diffObj map[string]any
	if err := json.Unmarshal(out.Bytes(), &diffObj); err != nil {
		t.Fatalf("diff -json invalid JSON: %v\n%s", err, out.String())
	}
	if diffObj["has_changes"] != true {
		t.Fatalf("expected has_changes=true in diff JSON, got %+v", diffObj)
	}
}

func TestCLIErrorExitCodes(t *testing.T) {
	testdata := filepath.Join("..", "..", "internal", "forge", "testdata")
	tmpDir := t.TempDir()

	// Create a symlink to verify symlink inputs are rejected with exit 2.
	linkPath := filepath.Join(tmpDir, "link.json")
	if err := os.Symlink(filepath.Join(testdata, "sample-openapi3.json"), linkPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	// Create a valid scenario and a symlink to it for diff error testing.
	validScenario := filepath.Join(tmpDir, "valid-scenario.json")
	{
		var out, errBuf bytes.Buffer
		if code := run([]string{"compile", "-input", filepath.Join(testdata, "sample-routes.txt"), "-out", validScenario}, nil, &out, &errBuf); code != 0 {
			t.Fatalf("prepare valid scenario failed: %s", errBuf.String())
		}
	}
	diffSymPath := filepath.Join(tmpDir, "scenario-link.json")
	if err := os.Symlink(validScenario, diffSymPath); err != nil {
		t.Fatalf("create scenario symlink: %v", err)
	}

	// Create a malformed JSON input file.
	badFile := filepath.Join(tmpDir, "bad.json")
	if err := os.WriteFile(badFile, []byte(`{"not":"openapi"}`), 0644); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{name: "unknown-subcmd", args: []string{"bogus"}, wantCode: 2},
		{name: "compile-missing-input", args: []string{"compile"}, wantCode: 2},
		{name: "compile-positional", args: []string{"compile", "-input", filepath.Join(testdata, "sample-routes.txt"), "extra"}, wantCode: 2},
		{name: "compile-bad-flag", args: []string{"compile", "-no-such-flag"}, wantCode: 2},
		{name: "compile-missing-file", args: []string{"compile", "-input", filepath.Join(tmpDir, "missing.json")}, wantCode: 2},
		{name: "compile-symlink-input", args: []string{"compile", "-input", linkPath}, wantCode: 2},
		{name: "compile-bad-spec", args: []string{"compile", "-input", badFile}, wantCode: 2},
		{name: "compile-bad-format", args: []string{"compile", "-input", filepath.Join(testdata, "sample-routes.txt"), "-format", "yaml"}, wantCode: 2},
		{name: "compile-seed-overflow", args: []string{"compile", "-input", filepath.Join(testdata, "sample-routes.txt"), "-seed", "5000000000"}, wantCode: 2},
		{name: "compile-invalid-depth", args: []string{"compile", "-input", filepath.Join(testdata, "sample-routes.txt"), "-deep-loop-depth", "1", "-out", "-"}, wantCode: 1},
		{name: "compile-opsec-domain", args: []string{"compile", "-input", filepath.Join(testdata, "sample-routes.txt"), "-domain", "helios.internal", "-out", "-"}, wantCode: 1},
		{name: "compile-opsec-prefix", args: []string{"compile", "-input", filepath.Join(testdata, "sample-routes.txt"), "-token-prefix", "hlk", "-out", "-"}, wantCode: 1},
		{name: "inspect-missing-input", args: []string{"inspect"}, wantCode: 2},
		{name: "inspect-bad-spec", args: []string{"inspect", "-input", badFile}, wantCode: 2},
		{name: "diff-missing-flags", args: []string{"diff"}, wantCode: 2},
		{name: "diff-missing-new", args: []string{"diff", "-old", validScenario}, wantCode: 2},
		{name: "diff-positional", args: []string{"diff", "-old", validScenario, "-new", validScenario, "extra"}, wantCode: 2},
		{name: "diff-symlink", args: []string{"diff", "-old", diffSymPath, "-new", validScenario}, wantCode: 2},
		{name: "diff-bad-scenario", args: []string{"diff", "-old", badFile, "-new", validScenario}, wantCode: 2},
		{name: "diff-missing-file", args: []string{"diff", "-old", filepath.Join(tmpDir, "nope.json"), "-new", validScenario}, wantCode: 2},
		{name: "version-positional", args: []string{"version", "extra"}, wantCode: 2},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := run(tc.args, strings.NewReader(""), &out, &errBuf)
			if code != tc.wantCode {
				t.Fatalf("args=%v got exit=%d want=%d (stdout=%q stderr=%q)", tc.args, code, tc.wantCode, out.String(), errBuf.String())
			}
		})
	}
}

func TestCLICanaryWorkflow(t *testing.T) {
	tmpDir := t.TempDir()
	presetPath := filepath.Join("..", "..", "config", "presets", "finops-gateway.json")

	// 1. Default scenario stdout preview (-out -) in text mode.
	var out, errBuf bytes.Buffer
	code := run([]string{"canary", "-out", "-"}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("canary default preview exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), canary.SchemaVersion) || !strings.Contains(out.String(), "architecture-canary.svg") || !strings.Contains(out.String(), "scenario_derived") {
		t.Fatalf("unexpected canary preview output:\n%s", out.String())
	}

	// 2. Default scenario stdout preview in -json mode (all 7 formats).
	out.Reset()
	errBuf.Reset()
	code = run([]string{"canary", "-out", "-", "-json"}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("canary -json exit=%d stderr=%s", code, errBuf.String())
	}
	var defManifest canary.Manifest
	if err := json.Unmarshal(out.Bytes(), &defManifest); err != nil {
		t.Fatalf("decode default canary manifest JSON: %v\n%s", err, out.String())
	}
	if defManifest.SchemaVersion != canary.SchemaVersion || defManifest.Version != "v8.1.0" ||
		defManifest.ChannelID != scene.ChannelCanary || defManifest.Channel != "canary" ||
		defManifest.KeyMode != canary.KeyModeScenarioDerived || defManifest.CampaignLabel != canary.DefaultCampaignLabel ||
		len(defManifest.Artifacts) != 7 {
		t.Fatalf("unexpected default canary manifest: %+v", defManifest)
	}

	// 3. Multi-format selection (-format env,kubeconfig,svg) written to directory.
	subDir := filepath.Join(tmpDir, "subset")
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"canary",
		"-scenario", presetPath,
		"-format", "env,kubeconfig,svg",
		"-campaign", "finops-ci-seed",
		"-base-url", "https://edge.meridian-pay.internal:8443",
		"-dns-zone", "oob.meridian-pay.internal",
		"-out", subDir,
		"-json",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("canary subset exit=%d stderr=%s", code, errBuf.String())
	}
	var subManifest canary.Manifest
	if err := json.Unmarshal(out.Bytes(), &subManifest); err != nil {
		t.Fatalf("decode subset manifest: %v", err)
	}
	if len(subManifest.Artifacts) != 3 ||
		subManifest.Artifacts[0].Format != canary.FormatEnv ||
		subManifest.Artifacts[1].Format != canary.FormatKubeconfig ||
		subManifest.Artifacts[2].Format != canary.FormatSVG {
		t.Fatalf("unexpected subset artifacts: %+v", subManifest.Artifacts)
	}
	entries, err := os.ReadDir(subDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 {
		t.Fatalf("expected 4 files (3 artifacts + canary-manifest.json), got %d", len(entries))
	}

	// 4. Full 7-format generation with custom scenario and valid 0600 -canary-key-file.
	keySecret := "cli-canary-explicit-hmac-secret-key-0123456789abcdef"
	keyPath := filepath.Join(tmpDir, "canary.key")
	if err := os.WriteFile(keyPath, []byte(keySecret+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	allDir := filepath.Join(tmpDir, "all-explicit")
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"canary",
		"-scenario", presetPath,
		"-format", "all",
		"-campaign", "finops-ci-seed",
		"-base-url", "https://edge.meridian-pay.internal:8443",
		"-dns-zone", "oob.meridian-pay.internal",
		"-canary-key-file", keyPath,
		"-out", allDir,
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("canary explicit key exit=%d stderr=%s", code, errBuf.String())
	}
	if strings.Contains(out.String(), keySecret) || strings.Contains(errBuf.String(), keySecret) {
		t.Fatal("canary key leaked to stdout or stderr")
	}
	if !strings.Contains(out.String(), "explicit_hmac") || !strings.Contains(out.String(), "Written 7 canary artifacts") {
		t.Fatalf("unexpected explicit text output:\n%s", out.String())
	}

	// Verify all 7 artifacts + manifest on disk: zero key leak, zero OpSec leak, and token verifies with explicit key.
	presetRaw, err := os.ReadFile(presetPath)
	if err != nil {
		t.Fatal(err)
	}
	w, err := scene.Compile(presetRaw)
	if err != nil {
		t.Fatal(err)
	}
	manifestDisk, err := os.ReadFile(filepath.Join(allDir, canary.ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(manifestDisk, []byte(keySecret)) {
		t.Fatal("canary key leaked into canary-manifest.json")
	}
	var allManifest canary.Manifest
	if err := json.Unmarshal(manifestDisk, &allManifest); err != nil {
		t.Fatal(err)
	}
	if allManifest.KeyMode != canary.KeyModeExplicitHMAC || len(allManifest.Artifacts) != 7 {
		t.Fatalf("unexpected disk manifest: %+v", allManifest)
	}

	opsecForbidden := []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"}
	for _, a := range allManifest.Artifacts {
		raw, err := os.ReadFile(filepath.Join(allDir, a.Filename))
		if err != nil {
			t.Fatalf("read %s: %v", a.Filename, err)
		}
		if bytes.Contains(raw, []byte(keySecret)) {
			t.Fatalf("canary key leaked into %s", a.Filename)
		}
		low := strings.ToLower(string(raw))
		for _, term := range opsecForbidden {
			if strings.Contains(low, term) {
				t.Fatalf("custom scenario artifact %s leaked OpSec term %q", a.Filename, term)
			}
		}
	}

	// Extract token from written .env.production and verify via scene.VerifyAnyTokenWindow with explicit key.
	envDisk, err := os.ReadFile(filepath.Join(allDir, ".env.production"))
	if err != nil {
		t.Fatal(err)
	}
	var envTok string
	for _, line := range strings.Split(string(envDisk), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && strings.HasSuffix(k, "_BOOTSTRAP_TOKEN") {
			envTok = v
			break
		}
	}
	if envTok == "" {
		t.Fatalf("missing BOOTSTRAP_TOKEN in written .env.production:\n%s", string(envDisk))
	}
	explicitSigningKey := w.DeriveCanarySigningKey([]byte(keySecret))
	runtimeMaster := scene.DeriveSigningKey(w.Seed(), []byte("cli-e2e-runtime-secret-32-bytes!"))
	ew := scene.NewStaticEpochWindow(w.TokenPrefix(), runtimeMaster).WithCanaryKey(w.TokenPrefix(), explicitSigningKey)
	cl, _, lag, ok := scene.VerifyAnyTokenWindow(ew, envTok)
	if !ok || cl.Channel != scene.ChannelCanary || cl.TokenSeq != 1 || lag != 0 {
		t.Fatalf("written .env.production token failed verification: ok=%v cl=%+v lag=%d", ok, cl, lag)
	}

	// Byte-for-byte consistency check: subset (scenario_derived) vs all (scenario_derived) for env, kubeconfig, svg.
	allDefaultDir := filepath.Join(tmpDir, "all-default")
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"canary",
		"-scenario", presetPath,
		"-format", "all",
		"-campaign", "finops-ci-seed",
		"-base-url", "https://edge.meridian-pay.internal:8443",
		"-dns-zone", "oob.meridian-pay.internal",
		"-out", allDefaultDir,
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("canary all default exit=%d stderr=%s", code, errBuf.String())
	}
	for _, name := range []string{".env.production", "kubeconfig.yaml", "architecture-canary.svg"} {
		b1, err := os.ReadFile(filepath.Join(subDir, name))
		if err != nil {
			t.Fatal(err)
		}
		b2, err := os.ReadFile(filepath.Join(allDefaultDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b1, b2) {
			t.Fatalf("CLI subset vs all bytes mismatch for %s", name)
		}
	}

	// 5. canary -h returns exit 0.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"canary", "-h"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("canary -h exit=%d want 0", code)
	}
}

func TestCLICanaryErrorExitCodesAndKeySecurity(t *testing.T) {
	tmpDir := t.TempDir()
	presetPath := filepath.Join("..", "..", "config", "presets", "finops-gateway.json")

	secretValue := "never-leak-this-secret-key-0123456789abcdef"
	validKey := filepath.Join(tmpDir, "valid.key")
	if err := os.WriteFile(validKey, []byte(secretValue), 0600); err != nil {
		t.Fatal(err)
	}

	badPermKey := filepath.Join(tmpDir, "badperm.key")
	if err := os.WriteFile(badPermKey, []byte(secretValue), 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(badPermKey, 0644)

	shortKey := filepath.Join(tmpDir, "short.key")
	if err := os.WriteFile(shortKey, []byte("short-secret-never-leak"), 0600); err != nil {
		t.Fatal(err)
	}

	symKey := filepath.Join(tmpDir, "sym.key")
	if err := os.Symlink(validKey, symKey); err != nil {
		t.Fatal(err)
	}

	symScenario := filepath.Join(tmpDir, "sym-scenario.json")
	if err := os.Symlink(presetPath, symScenario); err != nil {
		t.Fatal(err)
	}

	badScenario := filepath.Join(tmpDir, "bad-scenario.json")
	if err := os.WriteFile(badScenario, []byte(`{"not":"valid"}`), 0644); err != nil {
		t.Fatal(err)
	}

	realOutDir := filepath.Join(tmpDir, "real-out")
	if err := os.MkdirAll(realOutDir, 0755); err != nil {
		t.Fatal(err)
	}
	symOutDir := filepath.Join(tmpDir, "sym-out")
	if err := os.Symlink(realOutDir, symOutDir); err != nil {
		t.Fatal(err)
	}

	symFileDir := filepath.Join(tmpDir, "sym-file-out")
	if err := os.MkdirAll(symFileDir, 0755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(tmpDir, "victim.txt")
	if err := os.WriteFile(victim, []byte("SAFE"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(symFileDir, ".env.production")); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		args      []string
		wantCode  int
		skipWin   bool
		noLeakStr string
	}{
		{name: "bad-flag", args: []string{"canary", "-no-such-flag"}, wantCode: 2},
		{name: "positional-arg", args: []string{"canary", "extra"}, wantCode: 2},
		{name: "empty-out", args: []string{"canary", "-out", ""}, wantCode: 2},
		{name: "bad-format", args: []string{"canary", "-format", "pdf"}, wantCode: 2},
		{name: "empty-format", args: []string{"canary", "-format", ""}, wantCode: 2},
		{name: "bad-base-url-js", args: []string{"canary", "-base-url", "javascript:alert(1)"}, wantCode: 2},
		{name: "bad-base-url-userinfo", args: []string{"canary", "-base-url", "https://user:pass@example.com"}, wantCode: 2},
		{name: "bad-dns-zone", args: []string{"canary", "-dns-zone", "bad host"}, wantCode: 2},
		{name: "symlink-scenario", args: []string{"canary", "-scenario", symScenario}, wantCode: 2},
		{name: "bad-scenario", args: []string{"canary", "-scenario", badScenario}, wantCode: 2},
		{name: "missing-scenario", args: []string{"canary", "-scenario", filepath.Join(tmpDir, "nope.json")}, wantCode: 2},
		{name: "bad-perm-0644-key", args: []string{"canary", "-canary-key-file", badPermKey}, wantCode: 2, skipWin: true, noLeakStr: secretValue},
		{name: "symlink-key", args: []string{"canary", "-canary-key-file", symKey}, wantCode: 2, noLeakStr: secretValue},
		{name: "short-key", args: []string{"canary", "-canary-key-file", shortKey}, wantCode: 2, noLeakStr: "short-secret-never-leak"},
		{name: "missing-key", args: []string{"canary", "-canary-key-file", filepath.Join(tmpDir, "missing.key")}, wantCode: 2},
		{name: "symlink-out-dir", args: []string{"canary", "-out", symOutDir}, wantCode: 1},
		{name: "symlink-out-file", args: []string{"canary", "-out", symFileDir}, wantCode: 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.skipWin && runtime.GOOS == "windows" {
				t.Skip("POSIX permission check skipped on Windows")
			}
			var out, errBuf bytes.Buffer
			code := run(tc.args, strings.NewReader(""), &out, &errBuf)
			if code != tc.wantCode {
				t.Fatalf("args=%v got exit=%d want=%d (stdout=%q stderr=%q)", tc.args, code, tc.wantCode, out.String(), errBuf.String())
			}
			if tc.noLeakStr != "" {
				if strings.Contains(out.String(), tc.noLeakStr) || strings.Contains(errBuf.String(), tc.noLeakStr) {
					t.Fatalf("secret leaked in CLI output for %s", tc.name)
				}
			}
		})
	}

	// Ensure symlink target file was untouched.
	after, err := os.ReadFile(victim)
	if err != nil || string(after) != "SAFE" {
		t.Fatal("symlink victim was modified by failed canary write")
	}
}
