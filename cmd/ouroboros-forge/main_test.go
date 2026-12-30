package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestCLIWorkflowEndToEnd(t *testing.T) {
	testdata := filepath.Join("..", "..", "internal", "forge", "testdata")

	// 1. version subcommand
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("version exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "ouroboros-forge v3.1.0") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	// 2. help output returns exit 0
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-h"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("help exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "ouroboros-forge compile") {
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
}

func TestCLIErrorExitCodes(t *testing.T) {
	testdata := filepath.Join("..", "..", "internal", "forge", "testdata")
	tmpDir := t.TempDir()

	// Create a symlink to verify symlink inputs are rejected with exit 2.
	linkPath := filepath.Join(tmpDir, "link.json")
	if err := os.Symlink(filepath.Join(testdata, "sample-openapi3.json"), linkPath); err != nil {
		t.Fatalf("create symlink: %v", err)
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
