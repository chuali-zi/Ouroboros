package edge

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
)

func TestBurstTrackerDefaultsAndNilSafety(t *testing.T) {
	if bt := NewBurstTracker(0, 0, 0, 0, nil); bt != nil {
		t.Fatalf("expected nil BurstTracker for threshold=0, got %+v", bt)
	}
	if bt := NewBurstTracker(-42, time.Second, time.Second, 16, nil); bt != nil {
		t.Fatalf("expected nil BurstTracker for negative threshold, got %+v", bt)
	}

	var nilBT *BurstTracker
	if nilBT.Observe("198.51.100.1") {
		t.Fatal("nil BurstTracker.Observe must return false")
	}
	if nilBT.TrackedCount() != 0 {
		t.Fatal("nil BurstTracker.TrackedCount must return 0")
	}

	bt := NewBurstTracker(MaxAutoDivertBurst+500, 0, 0, 0, nil)
	if bt == nil {
		t.Fatal("expected non-nil BurstTracker")
	}
	if bt.threshold != MaxAutoDivertBurst {
		t.Fatalf("threshold=%d, want %d", bt.threshold, MaxAutoDivertBurst)
	}
	if bt.window != DefaultAutoDivertWindow {
		t.Fatalf("window=%s, want %s", bt.window, DefaultAutoDivertWindow)
	}
	if bt.ttl != DefaultAutoDivertTTL {
		t.Fatalf("ttl=%s, want %s", bt.ttl, DefaultAutoDivertTTL)
	}
	if bt.maxEntries != MaxBurstTrackedIPs {
		t.Fatalf("maxEntries=%d, want %d", bt.maxEntries, MaxBurstTrackedIPs)
	}
	if bt.clock == nil {
		t.Fatal("expected default clock to be non-nil")
	}

	if bt.Observe("") || bt.Observe("   \t ") {
		t.Fatal("empty/whitespace IP must return false")
	}
	if bt.TrackedCount() != 0 {
		t.Fatalf("empty IPs must not be tracked, got %d", bt.TrackedCount())
	}
}

func TestBurstTrackerThresholdBoundaries(t *testing.T) {
	now := time.Date(2026, 12, 31, 5, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// threshold = 1 triggers on the very first request and latches for TTL.
	bt1 := NewBurstTracker(1, 10*time.Second, 30*time.Second, 16, clock)
	if !bt1.Observe("198.51.100.1") {
		t.Fatal("threshold=1 must trigger on first Observe")
	}
	if bt1.TrackedCount() != 1 {
		t.Fatalf("TrackedCount=%d, want 1", bt1.TrackedCount())
	}
	now = now.Add(29 * time.Second)
	if !bt1.Observe("198.51.100.1") {
		t.Fatal("expected latch to remain active before TTL expiry")
	}
	now = now.Add(time.Second)
	if bt1.TrackedCount() != 0 {
		t.Fatalf("expected expired latch to be pruned at TTL boundary, got %d", bt1.TrackedCount())
	}

	// threshold = 5 triggers on exact 5th request in first window.
	bt5 := NewBurstTracker(5, 10*time.Second, 60*time.Second, 16, clock)
	for i := 1; i <= 4; i++ {
		if bt5.Observe("198.51.100.2") {
			t.Fatalf("request %d/%d triggered early", i, 5)
		}
		now = now.Add(time.Second)
	}
	if !bt5.Observe("198.51.100.2") {
		t.Fatal("exact 5th request must trigger")
	}
	assertBurstTrackerInvariants(t, bt5)
}

func TestBurstTrackerCrossWindowLinearDecay(t *testing.T) {
	now := time.Date(2026, 12, 31, 5, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// Window 1: 8 requests (< threshold=10).
	// At t=15s (5s into window 2 -> remaining weight 0.5 -> prev contributes 4.0):
	// 5 new requests => effective = 5 + 4 = 9 < 10 (false);
	// 6th new request => effective = 6 + 4 = 10 >= 10 (true).
	bt := NewBurstTracker(10, 10*time.Second, 60*time.Second, 32, clock)
	for i := 0; i < 8; i++ {
		if bt.Observe("198.51.100.10") {
			t.Fatalf("unexpected trigger in window 1 at i=%d", i)
		}
	}
	now = now.Add(15 * time.Second)
	for i := 1; i <= 5; i++ {
		if bt.Observe("198.51.100.10") {
			t.Fatalf("unexpected trigger in window 2 at i=%d (effective should be %d < 10)", i, i+4)
		}
	}
	if !bt.Observe("198.51.100.10") {
		t.Fatal("expected trigger when effective = 6 + 8*0.5 = 10")
	}

	// Verify decay near window end (weight 0.2) does NOT trigger prematurely,
	// and advancing >= 2 windows clears prior counts completely.
	bt2 := NewBurstTracker(5, 10*time.Second, 60*time.Second, 32, clock)
	now2 := time.Date(2026, 12, 31, 6, 0, 0, 0, time.UTC)
	bt2.clock = func() time.Time { return now2 }
	for i := 0; i < 4; i++ {
		if bt2.Observe("198.51.100.11") {
			t.Fatalf("unexpected trigger in window 1 at i=%d", i)
		}
	}
	now2 = now2.Add(18 * time.Second) // 8s into window 2 -> weight 0.2 -> prev contributes 0.8
	for i := 1; i <= 4; i++ {
		if bt2.Observe("198.51.100.11") {
			t.Fatalf("unexpected trigger at weight=0.2 (effective=%v < 5)", float64(i)+0.8)
		}
	}
	// Advance >= 2 windows from windowStart (10s -> 30s+): counts must reset to zero.
	now2 = now2.Add(20 * time.Second)
	if bt2.TrackedCount() != 0 {
		t.Fatalf("expected bucket expired after >=2 windows, got %d", bt2.TrackedCount())
	}
	for i := 1; i <= 4; i++ {
		if bt2.Observe("198.51.100.11") {
			t.Fatalf("unexpected trigger after 2-window reset at i=%d", i)
		}
	}
	if !bt2.Observe("198.51.100.11") {
		t.Fatal("expected trigger on 5th request after 2-window reset")
	}

	// Exact rational 2/3 boundary: window=9s, elapsed=3s, prev=3, curr=3, threshold=5.
	now3 := time.Date(2026, 12, 31, 7, 0, 0, 0, time.UTC)
	bt3 := NewBurstTracker(5, 9*time.Second, 60*time.Second, 32, func() time.Time { return now3 })
	for i := 0; i < 3; i++ {
		_ = bt3.Observe("198.51.100.20")
		_ = bt3.Observe("198.51.100.21")
	}
	// Exact 3s into window 2: effective = 3 + 3*(6/9) = 5.0 -> triggers on 3rd.
	now3 = now3.Add(12 * time.Second)
	if bt3.Observe("198.51.100.20") || bt3.Observe("198.51.100.20") {
		t.Fatal("unexpected early trigger before exact 2/3 boundary")
	}
	if !bt3.Observe("198.51.100.20") {
		t.Fatal("expected exact 3 + 3*(6/9) = 5 to trigger")
	}
	// 1ns past 3s into window 2: effective = 3 + 3*(6s-1ns)/9s < 5 -> must NOT trigger.
	now3 = now3.Add(time.Nanosecond)
	if bt3.Observe("198.51.100.21") || bt3.Observe("198.51.100.21") || bt3.Observe("198.51.100.21") {
		t.Fatal("expected 1ns past exact 2/3 boundary NOT to trigger")
	}

	// Backwards clock jump must never panic or corrupt state.
	now3 = now3.Add(-30 * time.Second)
	_ = bt3.Observe("198.51.100.21")
	assertBurstTrackerInvariants(t, bt3)
}

func TestBurstTrackerTTLLatchAndRecovery(t *testing.T) {
	cases := []struct {
		name   string
		window time.Duration
		ttl    time.Duration
	}{
		{"ttl_gt_2x_window", 10 * time.Second, 60 * time.Second},
		{"ttl_eq_window", 10 * time.Second, 10 * time.Second},
		{"ttl_lt_window", 10 * time.Second, 5 * time.Second},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC)
			bt := NewBurstTracker(3, tc.window, tc.ttl, 16, func() time.Time { return now })

			if bt.Observe("198.51.100.30") || bt.Observe("198.51.100.30") {
				t.Fatal("triggered before threshold")
			}
			if !bt.Observe("198.51.100.30") {
				t.Fatal("expected trigger on 3rd request")
			}

			// Stay latched up to 1ns before TTL expiry.
			now = now.Add(tc.ttl - time.Nanosecond)
			if !bt.Observe("198.51.100.30") {
				t.Fatal("expected IP to stay latched before TTL expiry")
			}
			if bt.TrackedCount() != 1 {
				t.Fatalf("TrackedCount=%d, want 1 during latch", bt.TrackedCount())
			}

			// At exact TTL expiry: recovers cleanly without immediate re-latch.
			now = now.Add(time.Nanosecond)
			if bt.Observe("198.51.100.30") {
				t.Fatal("expected recovery (false) on first request after TTL expiry")
			}
			if bt.Observe("198.51.100.30") {
				t.Fatal("expected second request after recovery still below threshold")
			}
			if !bt.Observe("198.51.100.30") {
				t.Fatal("expected fresh burst of 3 requests to re-trigger")
			}

			// Advance past TTL and verify TrackedCount prunes expired latched entry.
			now = now.Add(tc.ttl)
			if n := bt.TrackedCount(); n != 0 {
				t.Fatalf("TrackedCount=%d after TTL expiry, want 0", n)
			}
			assertBurstTrackerInvariants(t, bt)
		})
	}
}

func TestBurstTrackerLRUEviction4096(t *testing.T) {
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// 1. Small capacity = 1 edge case.
	bt1 := NewBurstTracker(3, 10*time.Second, 60*time.Second, 1, clock)
	_ = bt1.Observe("198.51.100.1")
	_ = bt1.Observe("198.51.100.2")
	if bt1.TrackedCount() != 1 {
		t.Fatalf("maxEntries=1 TrackedCount=%d, want 1", bt1.TrackedCount())
	}
	assertBurstTrackerInvariants(t, bt1)

	// 2. Small capacity = 3 verifying LRU promotion on hit.
	bt3 := NewBurstTracker(3, 10*time.Second, 60*time.Second, 3, clock)
	_ = bt3.Observe("198.51.100.1")
	_ = bt3.Observe("198.51.100.2")
	_ = bt3.Observe("198.51.100.3")
	// Promote .1 to MRU (count=2); .2 is now LRU.
	if bt3.Observe("198.51.100.1") {
		t.Fatal("unexpected trigger at count=2")
	}
	// Insert .4 -> evicts .2.
	_ = bt3.Observe("198.51.100.4")
	if bt3.TrackedCount() != 3 {
		t.Fatalf("TrackedCount=%d, want 3", bt3.TrackedCount())
	}
	// .1 must still have count=2, so 1 more triggers!
	if !bt3.Observe("198.51.100.1") {
		t.Fatal("expected promoted MRU entry .1 to retain count and trigger")
	}
	// .2 was evicted, so it needs 3 fresh requests.
	if bt3.Observe("198.51.100.2") || bt3.Observe("198.51.100.2") {
		t.Fatal("expected evicted LRU entry .2 to start from 0")
	}
	if !bt3.Observe("198.51.100.2") {
		t.Fatal("expected evicted entry .2 to trigger on 3rd fresh request")
	}
	assertBurstTrackerInvariants(t, bt3)

	// 3. Full default 4096-entry LRU eviction test.
	btFull := NewBurstTracker(3, 10*time.Second, 60*time.Second, 0, clock)
	ipAt := func(i int) string {
		return fmt.Sprintf("100.64.%d.%d", i/256, i%256)
	}
	for i := 0; i < MaxBurstTrackedIPs; i++ {
		ip := ipAt(i)
		if btFull.Observe(ip) {
			t.Fatalf("unexpected trigger for %s on 1st obs", ip)
		}
		if btFull.Observe(ip) {
			t.Fatalf("unexpected trigger for %s on 2nd obs", ip)
		}
	}
	if n := btFull.TrackedCount(); n != MaxBurstTrackedIPs {
		t.Fatalf("TrackedCount=%d, want %d", n, MaxBurstTrackedIPs)
	}

	// Re-observe ipAt(0) with a non-triggering tracker? Wait: ipAt(0) already has count=2,
	// so promote ipAt(0) to latched (count=3 -> true) while ipAt(1) becomes LRU.
	if !btFull.Observe(ipAt(0)) {
		t.Fatal("expected ipAt(0) to trigger on 3rd obs and move to MRU")
	}
	// Insert 4097th distinct IP -> must evict ipAt(1) (the LRU), capping at 4096.
	if btFull.Observe("203.0.113.250") {
		t.Fatal("unexpected trigger for 4097th IP on 1st obs")
	}
	if n := btFull.TrackedCount(); n != MaxBurstTrackedIPs {
		t.Fatalf("TrackedCount=%d after 4097th IP, want %d", n, MaxBurstTrackedIPs)
	}
	assertBurstTrackerInvariants(t, btFull)

	// ipAt(0) must still be tracked and latched.
	if !btFull.Observe(ipAt(0)) {
		t.Fatal("expected refreshed MRU ipAt(0) to remain latched")
	}
	// ipAt(1) was evicted, so its prior count=2 was discarded (1st & 2nd return false, 3rd returns true).
	if btFull.Observe(ipAt(1)) || btFull.Observe(ipAt(1)) {
		t.Fatal("expected evicted LRU ipAt(1) to restart from fresh count")
	}
	if !btFull.Observe(ipAt(1)) {
		t.Fatal("expected evicted ipAt(1) to trigger on 3rd fresh request")
	}
	assertBurstTrackerInvariants(t, btFull)
}

func TestProxyAutoDivertBurstEndToEndAndSafetyRedlines(t *testing.T) {
	// 1. Validate ProxyConfig error handling for invalid auto-divert settings.
	for _, cfg := range []ProxyConfig{
		{OriginURL: "http://127.0.0.1:9000", DecoyURL: "http://127.0.0.1:8080", AutoDivertBurst: -1},
		{OriginURL: "http://127.0.0.1:9000", DecoyURL: "http://127.0.0.1:8080", AutoDivertBurst: MaxAutoDivertBurst + 1},
		{OriginURL: "http://127.0.0.1:9000", DecoyURL: "http://127.0.0.1:8080", AutoDivertWindow: -time.Second},
		{OriginURL: "http://127.0.0.1:9000", DecoyURL: "http://127.0.0.1:8080", AutoDivertTTL: -time.Second},
	} {
		if _, err := NewProxy(cfg); err == nil {
			t.Errorf("expected NewProxy error for invalid config %+v", cfg)
		}
	}

	var originSeenLeak atomic.Bool
	var decoySeenLeak atomic.Bool
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-ouroboros-") {
				originSeenLeak.Store(true)
			}
		}
		w.Header().Set("X-Backend", "origin")
		w.Header().Set("X-Ouroboros-Internal", "must-be-stripped")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"backend":"origin"}`))
	}))
	defer originSrv.Close()

	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-ouroboros-") {
				decoySeenLeak.Store(true)
			}
		}
		w.Header().Set("X-Backend", "decoy")
		w.Header().Set("X-Ouroboros-Route", "must-be-stripped")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"backend":"decoy"}`))
	}))
	defer decoySrv.Close()

	pol, err := LoadPolicyBytes([]byte(`{
		"schema_version": "defense-plan-v1.0",
		"allowlist": ["10.0.0.0/24"],
		"uafg": {
			"findings": [
				{"finding_id":"SD-1","disposition":"accepted","action_class":"shadow_divert","route_path":"/debug/config","vuln_type":"secret_leak"}
			]
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}

	// 2. Default disabled (AutoDivertBurst=0): zero tracking, all benign requests go to origin.
	offProxy, err := NewProxy(ProxyConfig{
		OriginURL:  originSrv.URL,
		DecoyURL:   decoySrv.URL,
		Policy:     pol,
		Mode:       ModeEnforce,
		TrustProxy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if offProxy.burst != nil {
		t.Fatal("expected nil BurstTracker when AutoDivertBurst is 0")
	}
	for i := 0; i < 10; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/items", nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.1")
		offProxy.ServeHTTP(rec, req)
		if rec.Header().Get("X-Backend") != "origin" {
			t.Fatalf("disabled burst proxy diverted request %d", i)
		}
	}
	if st := offProxy.Stats(); st.AutoDiverts != 0 || st.BurstTrackedIPs != 0 {
		t.Fatalf("unexpected disabled stats: %+v", st)
	}

	// 3. Enabled BurstTracker with mock clock: threshold=3, window=10s, ttl=30s.
	now := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	bt := NewBurstTracker(3, 10*time.Second, 30*time.Second, MaxBurstTrackedIPs, clock)
	br := NewBreaker(10, DefaultBreakerWindow, clock)

	proxy, err := NewProxy(ProxyConfig{
		OriginURL:    originSrv.URL,
		DecoyURL:     decoySrv.URL,
		Policy:       pol,
		Breaker:      br,
		BurstTracker: bt,
		Mode:         ModeEnforce,
		TrustProxy:   true,
	})
	if err != nil {
		t.Fatal(err)
	}

	doReq := func(path, ip string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("X-Ouroboros-Spoof", "1")
		proxy.ServeHTTP(rec, req)
		return rec
	}

	// (a) Allowlist IP MUST NEVER enter BurstTracker or auto-divert.
	for i := 0; i < 6; i++ {
		rec := doReq("/recon/"+fmt.Sprintf("%d", i), "10.0.0.42")
		if rec.Header().Get("X-Backend") != "origin" {
			t.Fatalf("allowlist IP was diverted on request %d", i)
		}
	}
	if st := proxy.Stats(); st.AllowlistBypassed != 6 || st.AutoDiverts != 0 || st.ShadowDiverted != 0 || st.BurstTrackedIPs != 0 {
		t.Fatalf("allowlist leaked into burst tracker: %+v", st)
	}

	// (b) Stage 3(c) shadow_divert policy hit takes precedence and MUST NOT increment AutoDiverts or track IP in burst.
	recSD := doReq("/debug/config", "198.51.100.77")
	if recSD.Header().Get("X-Backend") != "decoy" {
		t.Fatalf("expected Stage 3(c) policy hit to divert, got %q", recSD.Header().Get("X-Backend"))
	}
	if st := proxy.Stats(); st.ShadowDiverted != 1 || st.AutoDiverts != 0 || st.BurstTrackedIPs != 0 {
		t.Fatalf("Stage 3(c) policy hit must not increment AutoDiverts or track IP: %+v", st)
	}

	// (c) Benign path burst from 198.51.100.50: 1 & 2 -> origin, 3 & 4 -> auto-diverted to decoy with zero OpSec leak.
	for i := 1; i <= 2; i++ {
		rec := doReq("/catalog?p="+fmt.Sprintf("%d", i), "198.51.100.50")
		if rec.Header().Get("X-Backend") != "origin" {
			t.Fatalf("req %d before threshold diverted unexpectedly", i)
		}
	}
	if st := proxy.Stats(); st.AutoDiverts != 0 || st.BurstTrackedIPs != 1 {
		t.Fatalf("unexpected pre-threshold stats: %+v", st)
	}

	for i := 3; i <= 4; i++ {
		rec := doReq("/catalog?p="+fmt.Sprintf("%d", i), "198.51.100.50")
		if rec.Header().Get("X-Backend") != "decoy" {
			t.Fatalf("req %d expected decoy auto-diversion, got %q", i, rec.Header().Get("X-Backend"))
		}
		for k := range rec.Header() {
			if strings.HasPrefix(strings.ToLower(k), "x-ouroboros-") {
				t.Fatalf("OpSec header leaked to client: %q", k)
			}
		}
		lowerBody := strings.ToLower(rec.Body.String())
		for _, forbidden := range []string{"helios", "hl_sid", "hlia", "ouroboros", "hlk"} {
			if strings.Contains(lowerBody, forbidden) {
				t.Fatalf("OpSec token %q leaked in body: %q", forbidden, rec.Body.String())
			}
		}
	}
	if originSeenLeak.Load() || decoySeenLeak.Load() {
		t.Fatal("X-Ouroboros-* request header was not stripped before forwarding")
	}

	st := proxy.Stats()
	if st.AutoDiverts != 2 || st.ShadowDiverted != 3 || st.BurstTrackedIPs != 1 {
		t.Fatalf("unexpected post-burst stats: %+v", st)
	}

	// Verify /edge/metrics reflects #16 and #17 accurately.
	admin := NewAdminHandler(proxy)
	mRec := httptest.NewRecorder()
	admin.ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/edge/metrics", nil))
	mBody := mRec.Body.String()
	if !strings.Contains(mBody, "ouroboros_edge_auto_diverts_total 2\n") ||
		!strings.Contains(mBody, "ouroboros_edge_burst_tracked_ips 1\n") {
		t.Fatalf("missing auto-divert metrics:\n%s", mBody)
	}

	// (d) Advance clock past TTL (30s): IP recovers to origin and TrackedCount drops to 0.
	now = now.Add(30 * time.Second)
	if stAfter := proxy.Stats(); stAfter.BurstTrackedIPs != 0 {
		t.Fatalf("expected BurstTrackedIPs=0 after TTL expiry, got %d", stAfter.BurstTrackedIPs)
	}
	recRecov := doReq("/catalog?p=recovered", "198.51.100.50")
	if recRecov.Header().Get("X-Backend") != "origin" {
		t.Fatalf("expected recovered IP to route back to origin, got %q", recRecov.Header().Get("X-Backend"))
	}

	// 4. Alert-only mode MUST NEVER auto-divert or populate BurstTracker.
	alertProxy, err := NewProxy(ProxyConfig{
		OriginURL:        originSrv.URL,
		DecoyURL:         decoySrv.URL,
		Mode:             ModeAlertOnly,
		TrustProxy:       true,
		AutoDivertBurst:  2,
		AutoDivertWindow: 10 * time.Second,
		AutoDivertTTL:    60 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/alert-test", nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.99")
		alertProxy.ServeHTTP(rec, req)
		if rec.Header().Get("X-Backend") != "origin" {
			t.Fatalf("alert-only mode diverted request %d", i)
		}
	}
	if stAlert := alertProxy.Stats(); stAlert.AutoDiverts != 0 || stAlert.ShadowDiverted != 0 || stAlert.BurstTrackedIPs != 0 {
		t.Fatalf("alert-only mode must not auto-divert or track bursts: %+v", stAlert)
	}

	// 5. Breaker Fail-Open safety net: when Breaker trips, burst auto-diversion MUST Fail-Open to origin
	// and MUST NOT increment AutoDiverts or ShadowDiverted.
	tightBreaker := NewBreaker(1, DefaultBreakerWindow, clock)
	tightBurst := NewBurstTracker(2, 10*time.Second, 60*time.Second, 64, clock)
	gatedProxy, err := NewProxy(ProxyConfig{
		OriginURL:    originSrv.URL,
		DecoyURL:     decoySrv.URL,
		Breaker:      tightBreaker,
		BurstTracker: tightBurst,
		Mode:         ModeEnforce,
		TrustProxy:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	sendGated := func(ip string) string {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/probe", nil)
		req.Header.Set("X-Forwarded-For", ip)
		gatedProxy.ServeHTTP(rec, req)
		return rec.Header().Get("X-Backend")
	}

	// IP #1 bursts (2 reqs) -> diverted to decoy (occupies breaker slot 1/1).
	if got := sendGated("203.0.113.1"); got != "origin" {
		t.Fatalf("IP #1 req 1: got %q, want origin", got)
	}
	if got := sendGated("203.0.113.1"); got != "decoy" {
		t.Fatalf("IP #1 req 2: got %q, want decoy", got)
	}

	// IP #2 bursts (2 reqs) -> burst triggers, breaker trips -> Fail-Open to origin!
	if got := sendGated("203.0.113.2"); got != "origin" {
		t.Fatalf("IP #2 req 1: got %q, want origin", got)
	}
	if got := sendGated("203.0.113.2"); got != "origin" {
		t.Fatalf("IP #2 req 2 must Fail-Open to origin when breaker trips, got %q", got)
	}
	stGated := gatedProxy.Stats()
	if !stGated.BreakerOpen || stGated.AutoDiverts != 1 || stGated.ShadowDiverted != 1 || stGated.FailOpenFallbacks != 1 {
		t.Fatalf("unexpected breaker-gated burst stats: %+v", stGated)
	}
}

func TestExtractTokenCandidateVaultAndConsul(t *testing.T) {
	vaultTok := "hl_0123456789abcdef0123456789abcdef"
	consulTok := "acme_fedcba9876543210fedcba9876543210"

	// Build a minimal JWT carrying a generic HoneyToken in jti.
	jwtPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"jti":"` + consulTok + `"}`))
	jwtTok := "eyJhbGciOiJIUzI1NiJ9." + jwtPayload + ".sig"

	cases := []struct {
		name   string
		header string
		value  string
		prefix string
		want   string
	}{
		{"vault_explicit_prefix", "X-Vault-Token", vaultTok, "hl", vaultTok},
		{"vault_lowercase_header", "x-vault-token", vaultTok, "hl", vaultTok},
		{"vault_generic_prefix", "X-Vault-Token", vaultTok, "", vaultTok},
		{"vault_ak_wrapped_generic", "X-Vault-Token", "ak_" + vaultTok, "", vaultTok},
		{"consul_explicit_prefix", "X-Consul-Token", consulTok, "acme", consulTok},
		{"consul_lowercase_header", "x-consul-token", consulTok, "acme", consulTok},
		{"consul_generic_prefix", "X-Consul-Token", consulTok, "", consulTok},
		{"consul_jwt_generic", "X-Consul-Token", jwtTok, "", consulTok},
		{"vault_wrong_prefix", "X-Vault-Token", vaultTok, "acme", ""},
		{"consul_non_token", "X-Consul-Token", "not-a-honeytoken", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/v1/secret/data/prod", nil)
			req.Header.Set(tc.header, tc.value)
			if got := extractTokenCandidate(req, tc.prefix); got != tc.want {
				t.Fatalf("extractTokenCandidate(%s=%q, prefix=%q)=%q, want %q", tc.header, tc.value, tc.prefix, got, tc.want)
			}
		})
	}

	// End-to-end Proxy verification: X-Vault-Token and X-Consul-Token trigger Stage 3(b) Console verify-token diversion.
	var verifiedTokens []string
	var mu sync.Mutex
	consoleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/control/verdict":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(engine.Verdict{Found: false})
		case "/control/verify-token":
			var body struct {
				Token string `json:"token"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			verifiedTokens = append(verifiedTokens, body.Token)
			mu.Unlock()
			valid := body.Token == vaultTok || body.Token == consulTok
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(engine.TokenVerification{Valid: valid})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer consoleSrv.Close()

	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "origin")
		w.WriteHeader(http.StatusOK)
	}))
	defer originSrv.Close()

	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "decoy")
		w.WriteHeader(http.StatusOK)
	}))
	defer decoySrv.Close()

	cc, err := NewConsoleClient(consoleSrv.URL, "test-console-key-0123456789abcdef01234567", time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.CloseIdleConnections()

	proxy, err := NewProxy(ProxyConfig{
		OriginURL:       originSrv.URL,
		DecoyURL:        decoySrv.URL,
		Console:         cc,
		Mode:            ModeEnforce,
		TrustProxy:      true,
		AutoDivertBurst: 50,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		hdr string
		tok string
		ip  string
	}{
		{"X-Vault-Token", vaultTok, "198.51.100.81"},
		{"X-Consul-Token", consulTok, "198.51.100.82"},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/v1/secret/data/db", nil)
		req.Header.Set("X-Forwarded-For", tc.ip)
		req.Header.Set(tc.hdr, tc.tok)
		proxy.ServeHTTP(rec, req)
		if rec.Header().Get("X-Backend") != "decoy" {
			t.Fatalf("header %s did not divert via Console VerifyToken, got %q", tc.hdr, rec.Header().Get("X-Backend"))
		}
	}

	st := proxy.Stats()
	if st.ShadowDiverted != 2 || st.AutoDiverts != 0 || st.BurstTrackedIPs != 0 {
		t.Fatalf("expected 2 token-verified shadow diverts and 0 auto-diverts: %+v", st)
	}
	mu.Lock()
	gotVerified := len(verifiedTokens)
	mu.Unlock()
	if gotVerified != 2 {
		t.Fatalf("expected 2 Console verify-token calls, got %d", gotVerified)
	}
}

func TestBurstTrackerAndProxyConcurrentRace(t *testing.T) {
	bt := NewBurstTracker(5, 200*time.Millisecond, 500*time.Millisecond, 64, nil)
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer originSrv.Close()
	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer decoySrv.Close()

	pol, err := LoadPolicyBytes([]byte(`{"schema_version":"defense-plan-v1.0","allowlist":["10.0.0.0/24"]}`))
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := NewProxy(ProxyConfig{
		OriginURL:    originSrv.URL,
		DecoyURL:     decoySrv.URL,
		Policy:       pol,
		BurstTracker: bt,
		Breaker:      NewBreaker(32, DefaultBreakerWindow, nil),
		Mode:         ModeEnforce,
		TrustProxy:   true,
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 60; i++ {
				ip := fmt.Sprintf("198.51.100.%d", (id*17+i)%96+1)
				if i%10 == 0 {
					ip = "10.0.0.5"
				}
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodGet, "/concurrent", nil)
				req.Header.Set("X-Forwarded-For", ip)
				proxy.ServeHTTP(rec, req)
				if i%7 == 0 {
					st := proxy.Stats()
					_ = RenderMetrics(st)
					if st.BurstTrackedIPs > 64 {
						t.Errorf("BurstTrackedIPs=%d exceeded cap 64", st.BurstTrackedIPs)
					}
				}
				if i%25 == 0 {
					proxy.ReloadPolicy(pol)
				}
			}
		}(g)
	}
	wg.Wait()

	assertBurstTrackerInvariants(t, bt)
	if n := bt.TrackedCount(); n < 0 || n > 64 {
		t.Fatalf("final TrackedCount=%d out of range [0, 64]", n)
	}
}
