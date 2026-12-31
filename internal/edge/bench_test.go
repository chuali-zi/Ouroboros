package edge

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/bundle"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func newBenchEdgePolicy(b *testing.B) *Policy {
	b.Helper()
	pol, err := LoadPolicyBytes([]byte(`{
		"schema_version": "defense-plan-v1.0",
		"run_id": "bench-edge-plan",
		"token_prefix": "hlk",
		"allowlist": ["10.0.0.0/24"],
		"uafg": {
			"findings": [
				{"finding_id":"VP-1","disposition":"accepted","action_class":"virtual_patch","route_path":"/api/v2/orders","param":"filter","exploit_pattern":"(?i)(union\\s+select|or\\s+1=1)"},
				{"finding_id":"VP-2","disposition":"accepted","action_class":"virtual_patch","route_path":"/api/v2/users","param":"q","exploit_pattern":"(?i)<script"},
				{"finding_id":"SD-1","disposition":"accepted","action_class":"shadow_divert","route_path":"/debug/config","vuln_type":"secret_leak"}
			]
		}
	}`))
	if err != nil {
		b.Fatal(err)
	}
	return pol
}

func newBenchMemProxy(b *testing.B, pol *Policy) *Proxy {
	b.Helper()
	okBody := []byte(`{"ok":true}`)
	memRT := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Status:        "200 OK",
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        http.Header{"Content-Type": {"application/json"}},
			Body:          io.NopCloser(bytes.NewReader(okBody)),
			ContentLength: int64(len(okBody)),
			Request:       r,
		}, nil
	})
	p, err := NewProxy(ProxyConfig{
		OriginURL:       "http://origin.internal:9000",
		DecoyURL:        "http://decoy.internal:8080",
		Policy:          pol,
		Mode:            ModeEnforce,
		TrustProxy:      true,
		OriginTransport: memRT,
		DecoyTransport:  memRT,
	})
	if err != nil {
		b.Fatal(err)
	}
	return p
}

func BenchmarkEdgePolicyMatch(b *testing.B) {
	pol := newBenchEdgePolicy(b)
	req := httptest.NewRequest(http.MethodGet, "/api/v2/orders?filter=1+UNION+SELECT+password", nil)

	b.ReportAllocs()
	b.ResetTimer()
	var sink bool
	for i := 0; i < b.N; i++ {
		matched := false
		for _, rule := range pol.VirtualPatches {
			if rule.MatchesRequest(req) {
				matched = true
				break
			}
		}
		if !matched {
			b.Fatal("expected virtual_patch match")
		}
		sink = matched
	}
	_ = sink
}

func BenchmarkEdgeProxyPassThrough(b *testing.B) {
	pol := newBenchEdgePolicy(b)
	proxy := newBenchMemProxy(b, pol)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v2/orders?filter=books", nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.10")
		proxy.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d", rec.Code)
		}
	}
}

func BenchmarkEdgeProxyVirtualPatch(b *testing.B) {
	pol := newBenchEdgePolicy(b)
	proxy := newBenchMemProxy(b, pol)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v2/orders?filter=1+UNION+SELECT+1", nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.20")
		proxy.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			b.Fatalf("status=%d", rec.Code)
		}
	}
}

func BenchmarkEdgeBreakerAllowDivert(b *testing.B) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	br := NewBreaker(DefaultMaxDivertIPs, DefaultBreakerWindow, func() time.Time { return now })
	ips := make([]string, 32)
	for i := range ips {
		ips[i] = fmt.Sprintf("198.51.100.%d", i+1)
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sink bool
	for i := 0; i < b.N; i++ {
		if !br.AllowDivert(ips[i&31]) {
			b.Fatal("expected AllowDivert=true within capacity")
		}
		sink = true
	}
	_ = sink
}

func BenchmarkEdgeRenderMetrics(b *testing.B) {
	st := Stats{
		Mode:               ModeEnforce,
		TotalRequests:      123456,
		OriginForwarded:    120000,
		ShadowDiverted:     2500,
		VirtualPatched:     900,
		AllowlistBypassed:  56,
		FailOpenFallbacks:  3,
		DecoyErrors:        1,
		BreakerOpen:        false,
		DivertedUniqueIPs:  14,
		SSEConnected:       true,
		PolicyReloads:      4,
		PolicyReloadErrors: 1,
		LastReloadUnix:     1767090000,
		DecoyPoolSize:      4,
		DecoyFailovers:     2,
		TarpitTotalMS:      4500,
		AutoDiverts:        120,
		BurstTrackedIPs:    18,
		BundleRevision:     42,
		BundlePulls:        1024,
		BundleRejections:   3,
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sink []byte
	for i := 0; i < b.N; i++ {
		sink = RenderMetrics(st)
	}
	_ = sink
}

func BenchmarkEdgeProxyReloadConcurrent(b *testing.B) {
	polA := newBenchEdgePolicy(b)
	polB, err := LoadPolicyBytes([]byte(`{
		"schema_version": "defense-plan-v1.0",
		"run_id": "bench-edge-plan-b",
		"token_prefix": "hlk",
		"allowlist": ["10.0.0.0/24"],
		"uafg": {
			"findings": [
				{"finding_id":"VP-1","disposition":"accepted","action_class":"virtual_patch","route_path":"/api/v2/orders","param":"filter","exploit_pattern":"(?i)(union\\s+select|or\\s+1=1)"},
				{"finding_id":"VP-3","disposition":"accepted","action_class":"virtual_patch","route_path":"/api/v2/admin","param":"cmd","exploit_pattern":"(?i);\\s*id"},
				{"finding_id":"SD-1","disposition":"accepted","action_class":"shadow_divert","route_path":"/debug/config","vuln_type":"secret_leak"}
			]
		}
	}`))
	if err != nil {
		b.Fatal(err)
	}
	proxy := newBenchMemProxy(b, polA)

	stopReload := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		toggle := false
		for {
			select {
			case <-stopReload:
				return
			default:
				if toggle {
					proxy.ReloadPolicy(polA)
				} else {
					proxy.ReloadPolicy(polB)
				}
				toggle = !toggle
			}
		}
	}()

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/api/v2/orders?filter=books", nil)
			req.Header.Set("X-Forwarded-For", "198.51.100.10")
			proxy.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				b.Errorf("status=%d", rec.Code)
				return
			}
		}
	})
	b.StopTimer()
	close(stopReload)
	wg.Wait()
}

func BenchmarkEdgeSelectDecoy(b *testing.B) {
	urls := make([]string, MaxDecoyPoolSize)
	for i := range urls {
		urls[i] = fmt.Sprintf("http://decoy-%02d.internal:8080", i)
	}
	proxy, err := NewProxy(ProxyConfig{
		OriginURL: "http://origin.internal:9000",
		DecoyURL:  strings.Join(urls, ","),
	})
	if err != nil {
		b.Fatal(err)
	}

	ips := make([]string, 64)
	for i := range ips {
		if i%2 == 0 {
			ips[i] = fmt.Sprintf("198.51.100.%d", i+1)
		} else {
			ips[i] = fmt.Sprintf("2001:db8:dead:beef::%x", i+1)
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sink int
	for i := 0; i < b.N; i++ {
		sink += proxy.SelectDecoyIndex(ips[i&63])
	}
	_ = sink
}

func BenchmarkEdgeBurstObserve(b *testing.B) {
	now := time.Date(2026, 12, 31, 5, 0, 0, 0, time.UTC)
	bt := NewBurstTracker(MaxAutoDivertBurst, DefaultAutoDivertWindow, DefaultAutoDivertTTL, MaxBurstTrackedIPs, func() time.Time { return now })
	ips := make([]string, 64)
	for i := range ips {
		ips[i] = fmt.Sprintf("198.51.100.%d", i+1)
	}
	// Pre-warm steady-state working set so the timed loop measures the O(1) hot path.
	for _, ip := range ips {
		_ = bt.Observe(ip)
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sink bool
	for i := 0; i < b.N; i++ {
		now = now.Add(time.Millisecond)
		sink = bt.Observe(ips[i&63])
	}
	_ = sink
}

func BenchmarkEdgeBundleVerifyAndApply(b *testing.B) {
	key := []byte("bench-edge-bundle-verify-apply-key-0123456789abcdef")
	now := time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC)
	planRaw := []byte(`{
		"schema_version": "defense-plan-v1.0",
		"run_id": "bench-bundle-plan",
		"allowlist": ["10.0.0.0/24"],
		"uafg": {
			"findings": [
				{"finding_id":"VP-1","disposition":"accepted","action_class":"virtual_patch","route_path":"/api/v2/orders","param":"filter","exploit_pattern":"(?i)(union\\s+select|or\\s+1=1)"},
				{"finding_id":"VP-2","disposition":"accepted","action_class":"virtual_patch","route_path":"/api/v2/users","param":"q","exploit_pattern":"(?i)<script"},
				{"finding_id":"SD-1","disposition":"accepted","action_class":"shadow_divert","route_path":"/debug/config","vuln_type":"secret_leak"}
			]
		}
	}`)
	scenRaw := []byte(`{"token_prefix":"hlk"}`)
	_, signedRaw, err := bundle.Sign(planRaw, key, bundle.SignOptions{
		Revision:      1,
		Issuer:        "ouroboros-bridge",
		ScenarioBytes: scenRaw,
		IssuedAt:      now,
		TTL:           time.Hour,
	})
	if err != nil {
		b.Fatal(err)
	}
	proxy := newBenchMemProxy(b, newBenchEdgePolicy(b))
	verifyNow := now.Add(time.Minute)

	b.ReportAllocs()
	b.ResetTimer()
	var sink BundleApplyResult
	for i := 0; i < b.N; i++ {
		proxy.bundleRevision.Store(0)
		res, err := proxy.ApplyBundleBytes(signedRaw, key, verifyNow)
		if err != nil {
			b.Fatal(err)
		}
		sink = res
	}
	_ = sink
}
