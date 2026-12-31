package bridge

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func BenchmarkBridgeParseBundle(b *testing.B) {
	bundleBytes, err := os.ReadFile(filepath.Join("testdata", "sample.bundle.json"))
	if err != nil {
		b.Fatalf("read sample.bundle.json: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		raw, err := ParseAuto(bundleBytes)
		if err != nil || len(raw.Findings) == 0 {
			b.Fatalf("ParseAuto failed: %v", err)
		}
	}
}

func BenchmarkBridgeTruthGate(b *testing.B) {
	raw, err := LoadSources(
		filepath.Join("testdata", "sample.bundle.json"),
		filepath.Join("testdata", "sample.defense-report.json"),
		"",
	)
	if err != nil {
		b.Fatalf("LoadSources: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		gate := RunTruthGate(raw)
		if len(gate.Audit) != len(raw.Findings) {
			b.Fatalf("unexpected audit count %d", len(gate.Audit))
		}
	}
}

func BenchmarkBridgeMinCut(b *testing.B) {
	raw, err := LoadSources(
		filepath.Join("testdata", "sample.bundle.json"),
		filepath.Join("testdata", "sample.defense-report.json"),
		"",
	)
	if err != nil {
		b.Fatalf("LoadSources: %v", err)
	}
	gate := RunTruthGate(raw)
	assets := normalizeAssets(raw)
	edges := BuildAttackGraph(assets, gate.ActiveFindings())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cut, err := SolveMinCut(edges, SuperSource, SuperSink)
		if err != nil || cut.MaxFlow <= 0 {
			b.Fatalf("SolveMinCut failed: flow=%d err=%v", cut.MaxFlow, err)
		}
	}
}

func BenchmarkBridgeCompileFull(b *testing.B) {
	raw, err := LoadSources(
		filepath.Join("testdata", "sample.bundle.json"),
		filepath.Join("testdata", "sample.defense-report.json"),
		"",
	)
	if err != nil {
		b.Fatalf("LoadSources: %v", err)
	}
	opts := CompileOptions{
		UpstreamAddr: "127.0.0.1:8080",
		OriginAddr:   "127.0.0.1:9000",
		Now:          time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC),
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := Compile(raw, opts)
		if err != nil || res.CompiledWorld == nil {
			b.Fatalf("Compile failed: %v", err)
		}
	}
}

func BenchmarkBridgePreflightDir(b *testing.B) {
	raw, err := LoadSources(
		filepath.Join("testdata", "sample.bundle.json"),
		filepath.Join("testdata", "sample.defense-report.json"),
		"",
	)
	if err != nil {
		b.Fatalf("LoadSources: %v", err)
	}
	fixedNow := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	res, err := Compile(raw, CompileOptions{Now: fixedNow})
	if err != nil {
		b.Fatalf("Compile: %v", err)
	}
	outDir := b.TempDir()
	if _, err := WriteArtifacts(res, outDir); err != nil {
		b.Fatalf("WriteArtifacts: %v", err)
	}
	opts := PreflightOptions{Now: fixedNow}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := PreflightDir(outDir, opts)
		if err != nil || !rep.Passed {
			b.Fatalf("PreflightDir failed: err=%v rep=%+v", err, rep)
		}
	}
}

func BenchmarkBridgeDrift(b *testing.B) {
	raw, err := LoadSources(
		filepath.Join("testdata", "sample.bundle.json"),
		filepath.Join("testdata", "sample.defense-report.json"),
		"",
	)
	if err != nil {
		b.Fatalf("LoadSources: %v", err)
	}
	fixedNow := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	res, err := Compile(raw, CompileOptions{Now: fixedNow})
	if err != nil {
		b.Fatalf("Compile: %v", err)
	}
	govBytes, err := os.ReadFile(filepath.Join("testdata", "sample.governance.json"))
	if err != nil {
		b.Fatalf("read sample.governance.json: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := AnalyzeDriftBytes(res.DefensePlanJSON, res.ScenarioJSON, govBytes, fixedNow)
		if err != nil || rep.SchemaVersion != DriftSchemaVersion {
			b.Fatalf("AnalyzeDriftBytes failed: err=%v rep=%+v", err, rep)
		}
	}
}
