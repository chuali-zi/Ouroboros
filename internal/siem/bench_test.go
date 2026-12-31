package siem

import (
	"testing"
	"time"
)

// BenchmarkSIEMFormatAll4 is Bench #70: measures throughput and allocations
// across all 4 SIEM output formats (CEF, RFC 5424 Syslog, Splunk HEC, Elastic ECS).
func BenchmarkSIEMFormatAll4(b *testing.B) {
	ev := Event{
		RecordType:     "signal",
		EventID:        "sig-bench-0042",
		Timestamp:      time.Date(2026, 12, 31, 12, 0, 0, 500000000, time.UTC),
		Host:           "ouroboros-edge-01",
		CampaignID:     "camp-bench-0042",
		WorkerID:       "worker-01",
		SourceIP:       "198.51.100.42",
		UserAgent:      "Mozilla/5.0 (compatible; ReconBot/1.0)",
		Method:         "POST",
		Path:           "/api/v1/credentials/export",
		Query:          "scope=all&format=json",
		VHost:          "secrets.internal.example",
		JA4:            "t13d1516h2_8daaf6152771_b0da82dd1658",
		Protocol:       "https",
		RouteKind:      "honey_secret_api",
		Rule:           "honeytoken_redeemed",
		Severity:       "critical",
		ConfidenceTier: "L4",
		Depth:          4,
		Status:         200,
		LatencyMS:      14,
		Bytes:          2048,
		HoneyTokenID:   "ht-bench-99",
		TokenAction:    "redeemed",
		ResourceID:     "res-bench-01",
		Summary:        "Adversary redeemed honeytoken ht-bench-99 at causal depth 4",
		MITREIDs:       []string{"T1078", "T1552.001"},
		Signals:        []string{"honeytoken_redeemed", "multi_worker_correlation"},
	}
	opts := FormatOptions{
		Host:       "ouroboros-edge-01",
		PID:        "1234",
		Index:      "ouroboros",
		Source:     "ouroboros",
		SourceType: "ouroboros:telemetry",
		ProductVer: Version,
	}

	sampleBytes := len(EncodeCEF(ev, opts)) +
		len(EncodeSyslog5424(ev, opts)) +
		len(EncodeSplunkHEC(ev, opts)) +
		len(EncodeElasticECS(ev, opts))

	b.ReportAllocs()
	b.SetBytes(int64(sampleBytes))
	b.ResetTimer()

	var sink int
	for i := 0; i < b.N; i++ {
		c := EncodeCEF(ev, opts)
		s := EncodeSyslog5424(ev, opts)
		h := EncodeSplunkHEC(ev, opts)
		e := EncodeElasticECS(ev, opts)
		sink += len(c) + len(s) + len(h) + len(e)
	}
	_ = sink
}
