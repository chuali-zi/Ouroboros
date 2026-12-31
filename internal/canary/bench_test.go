package canary

import (
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// BenchmarkCanaryGenerateAll (Bench #64) measures full 7-format deterministic
// canary decoy pack generation including token minting, manifest marshaling,
// and built-in XML/SVG validation.
func BenchmarkCanaryGenerateAll(b *testing.B) {
	w, err := scene.Compile([]byte(customProfileJSON))
	if err != nil {
		b.Fatal(err)
	}
	opts := Options{
		Formats:       []string{FormatAll},
		CampaignLabel: "bench-canary-pack",
		BaseURL:       "https://sensor.kestrel.internal:8443",
		DNSZone:       "oob.kestrel.internal",
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sink *Pack
	for i := 0; i < b.N; i++ {
		pack, err := Generate(w, opts)
		if err != nil {
			b.Fatal(err)
		}
		sink = pack
	}
	_ = sink
}
