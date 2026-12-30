package doctor

import (
	"context"
	"crypto/x509/pkix"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func BenchmarkDoctorRun(b *testing.B) {
	dir := b.TempDir()
	scenarioPath := writeTestFile(b, dir, "scenario.json", []byte(cleanScenarioJSON), 0o644)
	consoleKeyPath := writeTestFile(b, dir, "console.key", []byte(testConsoleKey+"\n"), 0o600)
	fedKeyPath := writeTestFile(b, dir, "fed.key", []byte(testFedKey+"\n"), 0o600)
	certPath, keyPath := generateTestCertFiles(b, dir, "tls",
		pkix.Name{CommonName: "edge.meridian-pay.internal", Organization: []string{"Meridian Operations"}},
		pkix.Name{},
		[]string{"edge.meridian-pay.internal"},
		testFixedNow.Add(-24*time.Hour),
		testFixedNow.Add(30*24*time.Hour),
		0o600,
	)
	bundleDir := buildTestBridgeBundle(b, dir, testFixedNow)
	planPath := filepath.Join(bundleDir, "defense-plan.json")
	consoleURL, _, stop := startMockConsole(b, mockConsoleOpts{
		strictAuthority: true,
		families:        DefaultExpectedMetricFamilies,
	})
	defer stop()

	tr := &http.Transport{
		Proxy:               nil,
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     30 * time.Second,
	}
	defer tr.CloseIdleConnections()
	httpClient := &http.Client{
		Transport: tr,
		Timeout:   DefaultProbeTimeout,
	}

	opts := Options{
		ScenarioPath:   scenarioPath,
		ConsoleKeyFile: consoleKeyPath,
		FedKeyFile:     fedKeyPath,
		TLSCertFile:    certPath,
		TLSKeyFile:     keyPath,
		PlanPath:       planPath,
		BundleDir:      bundleDir,
		LiveConsoleURL: consoleURL,
		Now:            testFixedNow,
		HTTPClient:     httpClient,
	}

	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep := Run(ctx, opts)
		if !rep.Passed || rep.PassCount != 7 {
			b.Fatalf("BenchmarkDoctorRun failed: passed=%v pass=%d warn=%d fail=%d\n%s",
				rep.Passed, rep.PassCount, rep.WarnCount, rep.FailCount, FormatText(rep))
		}
	}
}
