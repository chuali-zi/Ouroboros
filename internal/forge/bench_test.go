package forge

import (
	"os"
	"path/filepath"
	"testing"
)

func loadBenchFixture(b *testing.B, name string) []byte {
	b.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		b.Fatalf("read fixture %s: %v", name, err)
	}
	return raw
}

func BenchmarkForgeParseOpenAPI3(b *testing.B) {
	raw := loadBenchFixture(b, "sample-openapi3.json")

	b.ReportAllocs()
	b.ResetTimer()
	var sink *Spec
	for i := 0; i < b.N; i++ {
		spec, err := ParseAuto(raw)
		if err != nil {
			b.Fatal(err)
		}
		sink = spec
	}
	_ = sink
}

func BenchmarkForgeCompileOpenAPI3(b *testing.B) {
	raw := loadBenchFixture(b, "sample-openapi3.json")
	spec, err := ParseAuto(raw)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sink *CompileResult
	for i := 0; i < b.N; i++ {
		res, err := Compile(spec, ForgeOptions{})
		if err != nil {
			b.Fatal(err)
		}
		sink = res
	}
	_ = sink
}

func BenchmarkForgeCompileRoutes(b *testing.B) {
	raw := loadBenchFixture(b, "sample-routes.txt")
	spec, err := ParseAuto(raw)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sink *CompileResult
	for i := 0; i < b.N; i++ {
		res, err := Compile(spec, ForgeOptions{})
		if err != nil {
			b.Fatal(err)
		}
		sink = res
	}
	_ = sink
}

func BenchmarkForgeCompileHAR(b *testing.B) {
	raw := loadBenchFixture(b, "sample.har")

	b.ReportAllocs()
	b.ResetTimer()
	var sink *CompileResult
	for i := 0; i < b.N; i++ {
		spec, err := ParseHAR(raw)
		if err != nil {
			b.Fatal(err)
		}
		res, err := Compile(spec, ForgeOptions{})
		if err != nil {
			b.Fatal(err)
		}
		sink = res
	}
	_ = sink
}
