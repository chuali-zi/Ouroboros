package edge

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/bridge"
	"github.com/chuali-zi/Ouroboros/internal/bundle"
)

func FuzzEdgePolicyLoad(f *testing.F) {
	seeds := [][]byte{
		[]byte(``),
		[]byte(`{}`),
		[]byte(`{"schema_version":"defense-plan-v1.0"}`),
		[]byte(`{"schema_version":"defense-plan-v1.0","token_prefix":"hl","allowlist":["127.0.0.1/32","10.0.0.1","::1"],"uafg":{"findings":[{"finding_id":"F-1","disposition":"accepted","action_class":"virtual_patch","host":"app.internal","route_path":"/api/v1/items","param":"id","methods":["GET","POST"],"exploit_pattern":"(?i)union\\s+select"},{"finding_id":"F-2","disposition":"accepted","action_class":"shadow_divert","route_path":"/debug/config","vuln_type":"secret_leak"},{"finding_id":"F-3","disposition":"quarantined","action_class":"virtual_patch","route_path":"/ignored","exploit_pattern":"["}]}}`),
		[]byte(`{"schema_version":"defense-plan-v1.0","allowlist":["bad-cidr"]}`),
		[]byte(`{"schema_version":"defense-plan-v1.0","uafg":{"findings":[{"finding_id":"F-BAD","disposition":"accepted","action_class":"virtual_patch","route_path":"/x","exploit_pattern":"(?P<bad"}]}}`),
		[]byte{0xff, 0xfe, 0x00, '{', '}'},
	}
	for _, s := range seeds {
		f.Add(s)
	}

	// Also seed with a real bridge.Compile defense-plan.json if fixture is present.
	testdata := filepath.Join("..", "bridge", "testdata")
	if raw, err := bridge.LoadSources("", "", filepath.Join(testdata, "sample.generic.json")); err == nil {
		if res, err := bridge.Compile(raw, bridge.CompileOptions{}); err == nil && len(res.DefensePlanJSON) > 0 {
			f.Add(res.DefensePlanJSON)
		}
	}

	probeReq1 := httptest.NewRequest(http.MethodGet, "http://app.internal/api/v1/items?id=1+UNION+SELECT+1", nil)
	probeReq2 := httptest.NewRequest(http.MethodPost, "http://app.internal/debug/config?q=%3Cscript%3E", nil)

	f.Fuzz(func(t *testing.T, data []byte) {
		pol, err := LoadPolicyBytes(data)
		if err != nil {
			return
		}
		if pol == nil || pol.SchemaVersion == "" {
			t.Fatalf("LoadPolicyBytes returned nil policy or empty schema_version without error")
		}
		_ = pol.IsAllowlisted("127.0.0.1")
		_ = pol.IsAllowlisted("::ffff:10.0.0.1")
		for _, r := range pol.VirtualPatches {
			if r.ActionClass != bridge.ActionVirtualPatch {
				t.Fatalf("unexpected VirtualPatches action_class: %q", r.ActionClass)
			}
			_ = r.MatchesRequest(probeReq1)
			_ = r.MatchesRequest(probeReq2)
		}
		for _, r := range pol.ShadowDiverts {
			if r.ActionClass != bridge.ActionShadowDivert {
				t.Fatalf("unexpected ShadowDiverts action_class: %q", r.ActionClass)
			}
			_ = r.MatchesRequest(probeReq1)
			_ = r.MatchesRequest(probeReq2)
		}
	})
}

func assertBurstTrackerInvariants(t *testing.T, bt *BurstTracker) {
	t.Helper()
	bt.mu.Lock()
	defer bt.mu.Unlock()

	if len(bt.entries) > bt.maxEntries {
		t.Fatalf("entries len %d exceeds maxEntries %d", len(bt.entries), bt.maxEntries)
	}
	if len(bt.entries) == 0 {
		if bt.head != nil || bt.tail != nil {
			t.Fatalf("empty tracker has non-nil head=%v tail=%v", bt.head, bt.tail)
		}
		return
	}
	if bt.head == nil || bt.tail == nil {
		t.Fatalf("non-empty tracker (%d) has nil head/tail", len(bt.entries))
	}
	if bt.head.prev != nil {
		t.Fatalf("head.prev != nil")
	}
	if bt.tail.next != nil {
		t.Fatalf("tail.next != nil")
	}

	fwd := 0
	for cur := bt.head; cur != nil; cur = cur.next {
		fwd++
		if fwd > bt.maxEntries+1 {
			t.Fatalf("cycle detected in forward LRU walk")
		}
		if mapped, ok := bt.entries[cur.ip]; !ok || mapped != cur {
			t.Fatalf("LRU node %q not matched in map", cur.ip)
		}
		if cur.next != nil && cur.next.prev != cur {
			t.Fatalf("broken next.prev link at %q", cur.ip)
		}
		if cur.next == nil && cur != bt.tail {
			t.Fatalf("forward LRU walk ended before tail")
		}
	}

	bwd := 0
	for cur := bt.tail; cur != nil; cur = cur.prev {
		bwd++
		if bwd > bt.maxEntries+1 {
			t.Fatalf("cycle detected in backward LRU walk")
		}
		if cur.prev == nil && cur != bt.head {
			t.Fatalf("backward LRU walk ended before head")
		}
	}
	if fwd != len(bt.entries) || bwd != len(bt.entries) {
		t.Fatalf("LRU length mismatch: map=%d fwd=%d bwd=%d", len(bt.entries), fwd, bwd)
	}
}

func FuzzEdgeBurstTracker(f *testing.F) {
	f.Add(0, 1000, 5000, 4, []byte{0, 1, 2, 3})
	f.Add(-5, 0, 0, 0, []byte{1, 2, 3, 4})
	f.Add(1, 100, 500, 1, []byte{0, 0, 1, 1, 2, 2, 0x80, 10})
	f.Add(3, 1000, 3000, 3, []byte{2, 0, 2, 1, 2, 2, 2, 5, 3, 0, 4, 0, 5, 0, 0x80, 250})
	f.Add(10, 10000, 5000, 8, []byte{2, 0, 2, 0, 2, 0, 2, 150, 2, 0, 2, 255, 0x80, 200})
	f.Add(50000, -100, -50, -1, []byte{1, 0, 2, 200, 3, 250, 0x80, 255})

	ipPool := []string{
		"",
		"   ",
		"198.51.100.1",
		"198.51.100.2",
		"198.51.100.3",
		"198.51.100.4",
		"198.51.100.5",
		"198.51.100.6",
		"198.51.100.7",
		"198.51.100.8",
		"2001:db8::1",
		"2001:db8::2",
		"2001:db8::3",
		"2001:db8::4",
		"10.0.0.1",
		" 198.51.100.1 ",
	}

	f.Fuzz(func(t *testing.T, threshold, windowMs, ttlMs, maxEntries int, ops []byte) {
		now := time.Date(2026, 12, 31, 5, 0, 0, 0, time.UTC)
		win := time.Duration(windowMs) * time.Millisecond
		ttl := time.Duration(ttlMs) * time.Millisecond
		bt := NewBurstTracker(threshold, win, ttl, maxEntries, func() time.Time { return now })

		if threshold <= 0 {
			if bt != nil {
				t.Fatalf("expected nil BurstTracker for threshold=%d", threshold)
			}
			if bt.Observe("198.51.100.1") {
				t.Fatalf("nil BurstTracker.Observe returned true")
			}
			if bt.TrackedCount() != 0 {
				t.Fatalf("nil BurstTracker.TrackedCount != 0")
			}
			return
		}
		if bt == nil {
			t.Fatalf("expected non-nil BurstTracker for threshold=%d", threshold)
		}

		effMax := maxEntries
		if effMax <= 0 {
			effMax = MaxBurstTrackedIPs
		}
		effWin := bt.window
		effTTL := bt.ttl

		limit := len(ops)
		if limit > 256 {
			limit = 256
		}
		for i := 0; i+1 < limit; i += 2 {
			op := ops[i]
			arg := ops[i+1]

			// Step clock across sub-window, cross-window, >2x window, >TTL, and occasional backward jump.
			switch arg & 7 {
			case 0:
				// 0ms delta
			case 1:
				now = now.Add(time.Duration(arg) * time.Millisecond)
			case 2:
				now = now.Add(effWin / 2)
			case 3:
				now = now.Add(effWin)
			case 4:
				now = now.Add(effWin + effWin/3)
			case 5:
				now = now.Add(effWin + effWin)
			case 6:
				now = now.Add(effTTL + time.Millisecond)
			case 7:
				// Simulate backwards NTP clock jump.
				now = now.Add(-time.Duration(arg) * time.Millisecond)
			}

			if op&0x80 != 0 {
				n := bt.TrackedCount()
				if n < 0 || n > effMax {
					t.Fatalf("TrackedCount=%d out of range [0, %d]", n, effMax)
				}
			} else {
				ip := ipPool[int(op)&15]
				got := bt.Observe(ip)
				if (ip == "" || ip == "   ") && got {
					t.Fatalf("Observe(%q) returned true", ip)
				}
			}
			assertBurstTrackerInvariants(t, bt)
		}

		n := bt.TrackedCount()
		if n < 0 || n > effMax {
			t.Fatalf("final TrackedCount=%d out of range [0, %d]", n, effMax)
		}
		assertBurstTrackerInvariants(t, bt)
	})
}

func FuzzEdgeBundleApply(f *testing.F) {
	key := []byte("fuzz-edge-bundle-apply-hmac-key-0123456789abcdef")
	wrongKey := []byte("fuzz-edge-wrong-apply-hmac-key-fedcba9876543210!")
	fixedNow := time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC)

	validPlan := []byte(`{
		"schema_version": "defense-plan-v1.0",
		"run_id": "fuzz-plan",
		"allowlist": ["127.0.0.1/32"],
		"uafg": {
			"findings": [
				{"finding_id":"VP-1","disposition":"accepted","action_class":"virtual_patch","route_path":"/api/items","param":"q","exploit_pattern":"(?i)union\\s+select"},
				{"finding_id":"SD-1","disposition":"accepted","action_class":"shadow_divert","route_path":"/debug/env","vuln_type":"secret_leak"}
			]
		}
	}`)
	validScenario := []byte(`{"token_prefix":"fuz"}`)
	badPlan := []byte(`{"schema_version":"defense-plan-v1.0","uafg":{"findings":[{"finding_id":"BAD","disposition":"accepted","action_class":"virtual_patch","route_path":"/x","exploit_pattern":"[bad"}]}}`)

	f.Add([]byte(``), false, uint8(0))
	f.Add([]byte(`{}`), false, uint8(0))
	f.Add([]byte{0xff, 0xfe, 0x00, '{', '}'}, false, uint8(0))

	if _, raw1, err := bundle.Sign(validPlan, key, bundle.SignOptions{Revision: 1, IssuedAt: fixedNow, TTL: time.Hour}); err == nil {
		f.Add(raw1, false, uint8(0))
		f.Add(raw1, false, uint8(1))
		f.Add(raw1, true, uint8(0))
		tampered := append([]byte(nil), raw1...)
		if len(tampered) > 10 {
			tampered[len(tampered)-2] ^= 0x01
		}
		f.Add(tampered, false, uint8(0))
	}
	if _, raw2, err := bundle.Sign(validPlan, key, bundle.SignOptions{Revision: 2, ScenarioBytes: validScenario, IssuedAt: fixedNow, TTL: time.Hour}); err == nil {
		f.Add(raw2, false, uint8(1))
		f.Add(raw2, false, uint8(3))
	}
	if _, rawExp, err := bundle.Sign(validPlan, key, bundle.SignOptions{Revision: 3, IssuedAt: fixedNow.Add(-2 * time.Hour), TTL: 30 * time.Minute}); err == nil {
		f.Add(rawExp, false, uint8(0))
	}
	if _, rawBadPlan, err := bundle.Sign(badPlan, key, bundle.SignOptions{Revision: 4, IssuedAt: fixedNow, TTL: time.Hour}); err == nil {
		f.Add(rawBadPlan, false, uint8(0))
	}

	basePol, err := LoadPolicyBytes(validPlan)
	if err != nil {
		f.Fatalf("LoadPolicyBytes basePol: %v", err)
	}
	noopRT := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(bytes.NewReader(nil)),
			Request:    r,
		}, nil
	})
	var proxyPool sync.Pool

	f.Fuzz(func(t *testing.T, raw []byte, useWrongKey bool, preRev uint8) {
		var proxy *Proxy
		if v := proxyPool.Get(); v != nil {
			proxy = v.(*Proxy)
		} else {
			p, err := NewProxy(ProxyConfig{
				OriginURL:       "http://origin.internal:9000",
				DecoyURL:        "http://decoy.internal:8080",
				Policy:          basePol,
				OriginTransport: noopRT,
				DecoyTransport:  noopRT,
			})
			if err != nil {
				t.Fatalf("NewProxy: %v", err)
			}
			proxy = p
		}
		defer proxyPool.Put(proxy)

		proxy.policy.Store(basePol)
		initRev := uint64(preRev % 5)
		proxy.bundleRevision.Store(initRev)

		activeKey := key
		if useWrongKey {
			activeKey = wrongKey
		}

		beforePol := proxy.Policy()
		beforeRev := proxy.BundleRevision()
		beforeStats := proxy.Stats()

		res, err := proxy.ApplyBundleBytes(raw, activeKey, fixedNow)
		afterStats := proxy.Stats()
		if err != nil {
			if proxy.Policy() != beforePol {
				t.Fatalf("Fail-Safe violated: policy pointer changed on error %v", err)
			}
			if proxy.BundleRevision() != beforeRev {
				t.Fatalf("Fail-Safe violated: revision changed from %d to %d on error %v", beforeRev, proxy.BundleRevision(), err)
			}
			if afterStats.BundleRejections != beforeStats.BundleRejections+1 {
				t.Fatalf("BundleRejections=%d, want %d", afterStats.BundleRejections, beforeStats.BundleRejections+1)
			}
			if afterStats.PolicyReloadErrors != beforeStats.PolicyReloadErrors+1 {
				t.Fatalf("PolicyReloadErrors=%d, want %d", afterStats.PolicyReloadErrors, beforeStats.PolicyReloadErrors+1)
			}
			if afterStats.PolicyReloads != beforeStats.PolicyReloads {
				t.Fatalf("PolicyReloads changed on error: %d -> %d", beforeStats.PolicyReloads, afterStats.PolicyReloads)
			}
			return
		}

		if res.Revision <= beforeRev {
			t.Fatalf("accepted non-monotonic revision %d <= %d", res.Revision, beforeRev)
		}
		if proxy.BundleRevision() != res.Revision {
			t.Fatalf("BundleRevision=%d != res.Revision=%d", proxy.BundleRevision(), res.Revision)
		}
		pol := proxy.Policy()
		if pol == nil || pol.SchemaVersion == "" {
			t.Fatalf("accepted nil policy or empty schema_version")
		}
		if res.BundleID == "" || res.KeyID != bundle.KeyID(activeKey) || len(res.PolicySHA256) != 64 || len(res.RawSHA256) != 64 {
			t.Fatalf("malformed BundleApplyResult: %+v", res)
		}
		if afterStats.BundleRejections != beforeStats.BundleRejections || afterStats.PolicyReloads != beforeStats.PolicyReloads+1 {
			t.Fatalf("unexpected stats after apply: before=%+v after=%+v", beforeStats, afterStats)
		}

		// Re-applying the exact same bundle immediately must fail with ErrRollback and keep state unchanged.
		if _, err2 := proxy.ApplyBundleBytes(raw, activeKey, fixedNow); !errors.Is(err2, bundle.ErrRollback) {
			t.Fatalf("immediate replay got err=%v, want ErrRollback", err2)
		}
		if proxy.Policy() != pol || proxy.BundleRevision() != res.Revision {
			t.Fatal("Fail-Safe violated on immediate rollback replay")
		}
	})
}
