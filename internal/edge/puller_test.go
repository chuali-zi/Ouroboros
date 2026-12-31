package edge

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/bundle"
)

func testBundleKey() []byte {
	return []byte("ouroboros-edge-bundle-puller-key-0123456789abcdef")
}

func testPolicyJSONForRoute(runID, routePath, tokenPrefix string) []byte {
	prefixField := ""
	if tokenPrefix != "" {
		prefixField = fmt.Sprintf(`"token_prefix": %q,`, tokenPrefix)
	}
	return []byte(fmt.Sprintf(`{
		"schema_version": "defense-plan-v1.0",
		"run_id": %q,
		%s
		"uafg": {
			"findings": [
				{
					"finding_id": "VP-1",
					"disposition": "accepted",
					"action_class": "virtual_patch",
					"route_path": %q,
					"param": "q",
					"exploit_pattern": "(?i)evil"
				}
			]
		}
	}`, runID, prefixField, routePath))
}

func newTestInMemProxy(t *testing.T, pol *Policy) *Proxy {
	t.Helper()
	okRT := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := []byte("origin-ok")
		return &http.Response{
			StatusCode:    http.StatusOK,
			Status:        "200 OK",
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        http.Header{"Content-Type": {"text/plain"}, "X-Backend": {"origin"}},
			Body:          io.NopCloser(bytes.NewReader(body)),
			ContentLength: int64(len(body)),
			Request:       r,
		}, nil
	})
	p, err := NewProxy(ProxyConfig{
		OriginURL:       "http://origin.internal:9000",
		DecoyURL:        "http://decoy.internal:8080",
		Policy:          pol,
		Mode:            ModeEnforce,
		TrustProxy:      true,
		OriginTransport: okRT,
		DecoyTransport:  okRT,
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	return p
}

// verifyFedStyleBundleGET mirrors federation.Hub's HMAC-SHA256 GET auth logic
// using pure stdlib (keeping internal/edge completely decoupled from internal/federation).
func verifyFedStyleBundleGET(r *http.Request, key []byte, now time.Time, skew time.Duration) bool {
	tsVals := r.Header.Values(bundleTimestampHeader)
	sigVals := r.Header.Values(bundleSignatureHeader)
	if len(tsVals) != 1 || len(sigVals) != 1 {
		return false
	}
	tsStr := tsVals[0]
	sec, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || sec < 0 || strconv.FormatInt(sec, 10) != tsStr {
		return false
	}
	if !strings.HasPrefix(sigVals[0], bundleSigPrefix) {
		return false
	}
	gotHex := strings.TrimPrefix(sigVals[0], bundleSigPrefix)
	gotSig, err := hex.DecodeString(gotHex)
	if err != nil || len(gotSig) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("GET\n" + r.URL.Path + "\n" + tsStr))
	if !hmac.Equal(gotSig, mac.Sum(nil)) {
		return false
	}
	reqTime := time.Unix(sec, 0).UTC()
	nowSec := time.Unix(now.UTC().Unix(), 0).UTC()
	return !reqTime.Before(nowSec.Add(-skew)) && !reqTime.After(nowSec.Add(skew))
}

func TestProxyApplyBundleBytesFailSafeAndScenarioTokenPrefix(t *testing.T) {
	key := testBundleKey()
	baseNow := time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC)
	proxy := newTestInMemProxy(t, nil)

	// Nil proxy safety check.
	var nilProxy *Proxy
	if nilProxy.BundleRevision() != 0 {
		t.Fatalf("nilProxy.BundleRevision=%d, want 0", nilProxy.BundleRevision())
	}
	if _, err := nilProxy.ApplyBundleBytes([]byte("{}"), key, baseNow); err == nil {
		t.Fatal("expected error for nil proxy")
	}

	// Rev 1: policy omits token_prefix, scenario provides token_prefix="hnb".
	pol1 := testPolicyJSONForRoute("run-rev-1", "/api/v1/one", "")
	scen1 := []byte(`{"token_prefix":"hnb"}`)
	b1, raw1, err := bundle.Sign(pol1, key, bundle.SignOptions{
		Revision:      1,
		Issuer:        "test-bridge",
		ScenarioBytes: scen1,
		IssuedAt:      baseNow,
		TTL:           time.Hour,
	})
	if err != nil {
		t.Fatalf("Sign rev1: %v", err)
	}

	res1, err := proxy.ApplyBundleBytes(raw1, key, baseNow.Add(time.Minute))
	if err != nil {
		t.Fatalf("ApplyBundleBytes rev1: %v", err)
	}
	if res1.BundleID != b1.BundleID || res1.Revision != 1 || res1.Issuer != "test-bridge" ||
		res1.KeyID != bundle.KeyID(key) || res1.PolicySHA256 != b1.PolicySHA256 || len(res1.RawSHA256) != 64 {
		t.Fatalf("unexpected res1: %+v", res1)
	}
	if proxy.BundleRevision() != 1 {
		t.Fatalf("BundleRevision=%d, want 1", proxy.BundleRevision())
	}
	active1 := proxy.Policy()
	if active1 == nil || active1.TokenPrefix != "hnb" || active1.RunID != "run-rev-1" {
		t.Fatalf("unexpected active rev1 policy: %+v", active1)
	}

	// Rev 2: explicit policy token_prefix takes precedence over scenario token_prefix.
	pol2 := testPolicyJSONForRoute("run-rev-2", "/api/v1/two", "pol")
	b2, raw2, err := bundle.Sign(pol2, key, bundle.SignOptions{
		Revision:      2,
		Issuer:        "test-bridge",
		ScenarioBytes: scen1,
		IssuedAt:      baseNow.Add(2 * time.Minute),
		TTL:           time.Hour,
	})
	if err != nil {
		t.Fatalf("Sign rev2: %v", err)
	}
	res2, err := proxy.ApplyBundleBytes(raw2, key, baseNow.Add(3*time.Minute))
	if err != nil {
		t.Fatalf("ApplyBundleBytes rev2: %v", err)
	}
	if res2.BundleID != b2.BundleID || res2.Revision != 2 {
		t.Fatalf("unexpected res2: %+v", res2)
	}
	active2 := proxy.Policy()
	if active2 == nil || active2.TokenPrefix != "pol" || active2.RunID != "run-rev-2" {
		t.Fatalf("unexpected active rev2 policy: %+v", active2)
	}

	// Rollback checks: rev == curRev (2) and rev < curRev (1) must fail and preserve active2.
	if _, err := proxy.ApplyBundleBytes(raw2, key, baseNow.Add(4*time.Minute)); !errors.Is(err, bundle.ErrRollback) {
		t.Fatalf("re-applying rev2: got err=%v, want ErrRollback", err)
	}
	if _, err := proxy.ApplyBundleBytes(raw1, key, baseNow.Add(4*time.Minute)); !errors.Is(err, bundle.ErrRollback) {
		t.Fatalf("rolling back to rev1: got err=%v, want ErrRollback", err)
	}

	// Tampered bundle (wrong key / altered byte) -> ErrSignatureInvalid.
	wrongKey := []byte("wrong-hmac-key-0123456789abcdef0123456789abcdef")
	_, rawWrongKey, err := bundle.Sign(pol2, wrongKey, bundle.SignOptions{Revision: 3, IssuedAt: baseNow})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proxy.ApplyBundleBytes(rawWrongKey, key, baseNow.Add(4*time.Minute)); !errors.Is(err, bundle.ErrSignatureInvalid) {
		t.Fatalf("wrong key: got err=%v, want ErrSignatureInvalid", err)
	}

	// Expired bundle -> ErrExpired.
	_, rawExp, err := bundle.Sign(pol2, key, bundle.SignOptions{
		Revision: 4,
		IssuedAt: baseNow.Add(-2 * time.Hour),
		TTL:      30 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proxy.ApplyBundleBytes(rawExp, key, baseNow.Add(4*time.Minute)); !errors.Is(err, bundle.ErrExpired) {
		t.Fatalf("expired bundle: got err=%v, want ErrExpired", err)
	}

	// Validly signed bundle carrying invalid defense-plan policy (bad regex) -> rejected, active2 untouched.
	badPlan := []byte(`{"schema_version":"defense-plan-v1.0","uafg":{"findings":[{"finding_id":"BAD","disposition":"accepted","action_class":"virtual_patch","route_path":"/x","exploit_pattern":"[unclosed"}]}}`)
	_, rawBadPlan, err := bundle.Sign(badPlan, key, bundle.SignOptions{Revision: 5, IssuedAt: baseNow})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proxy.ApplyBundleBytes(rawBadPlan, key, baseNow.Add(4*time.Minute)); err == nil {
		t.Fatal("expected error for invalid policy regex inside signed bundle")
	}

	// Fail-Safe invariant verification: active policy pointer and revision untouched, counters exact.
	if proxy.Policy() != active2 {
		t.Fatal("Fail-Safe violated: active policy changed after failed ApplyBundleBytes")
	}
	if proxy.BundleRevision() != 2 {
		t.Fatalf("BundleRevision=%d, want 2", proxy.BundleRevision())
	}
	st := proxy.Stats()
	if st.PolicyReloads != 2 || st.BundleRevision != 2 || st.BundleRejections != 5 || st.PolicyReloadErrors != 5 {
		t.Fatalf("unexpected stats after 2 ok + 5 rejected bundles: %+v", st)
	}
}

func TestBundlePullerValidationAndKeyDefensiveCopy(t *testing.T) {
	proxy := newTestInMemProxy(t, nil)
	key := testBundleKey()

	badCases := []BundlePullerConfig{
		{URL: "", Key: key, Proxy: proxy},
		{URL: "ftp://127.0.0.1:9443/federation/bundle", Key: key, Proxy: proxy},
		{URL: "http://", Key: key, Proxy: proxy},
		{URL: "http://user:pass@127.0.0.1:9443/federation/bundle", Key: key, Proxy: proxy},
		{URL: "http://127.0.0.1:9443/federation/bundle#frag", Key: key, Proxy: proxy},
		{URL: "http://127.0.0.1:99999/federation/bundle", Key: key, Proxy: proxy},
		{URL: "http://127.0.0.1:9443/bad\npath", Key: key, Proxy: proxy},
		{URL: "http://127.0.0.1:9443/federation/bundle", Key: []byte("too-short"), Proxy: proxy},
		{URL: "http://127.0.0.1:9443/federation/bundle", Key: bytes.Repeat([]byte("a"), bundle.MaxKeyBytes+1), Proxy: proxy},
		{URL: "http://127.0.0.1:9443/federation/bundle", Key: key, Proxy: nil},
		{URL: "http://127.0.0.1:9443/federation/bundle", Key: key, Proxy: proxy, PollInterval: -time.Second},
		{URL: "http://127.0.0.1:9443/federation/bundle", Key: key, Proxy: proxy, FetchTimeout: -time.Second},
	}
	for i, tc := range badCases {
		if _, err := NewBundlePuller(tc); err == nil {
			t.Errorf("case %d: expected NewBundlePuller validation error", i)
		}
	}

	// Verify defensive key copy: mutating caller key slice after NewBundlePuller must not affect signing/verification.
	now := time.Date(2026, 12, 31, 8, 30, 0, 0, time.UTC)
	origKey := append([]byte(nil), key...)
	callerKey := append([]byte(nil), key...)

	_, raw1, err := bundle.Sign(testPolicyJSONForRoute("def-copy", "/vp-copy", ""), origKey, bundle.SignOptions{
		Revision: 1,
		IssuedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !verifyFedStyleBundleGET(r, origKey, now, 5*time.Minute) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw1)
	}))
	defer srv.Close()

	puller, err := NewBundlePuller(BundlePullerConfig{
		URL:   srv.URL + "/federation/bundle",
		Key:   callerKey,
		Proxy: proxy,
		Clock: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewBundlePuller: %v", err)
	}
	defer puller.CloseIdleConnections()

	// Wipe callerKey after construction.
	for i := range callerKey {
		callerKey[i] = 0
	}

	applied, res, err := puller.PullOnce(context.Background())
	if err != nil || !applied || res.Revision != 1 {
		t.Fatalf("PullOnce after caller key wipe failed: applied=%v res=%+v err=%v", applied, res, err)
	}
}

func TestBundlePullerHMACAuthETag304AndAtomicHotUpdate(t *testing.T) {
	key := testBundleKey()
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	proxy := newTestInMemProxy(t, nil)

	b1, raw1, err := bundle.Sign(testPolicyJSONForRoute("fed-rev-1", "/api/v1/rev1", ""), key, bundle.SignOptions{
		Revision:      1,
		Issuer:        "ouroboros-bridge",
		ScenarioBytes: []byte(`{"token_prefix":"fed1"}`),
		IssuedAt:      now,
		TTL:           time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	b2, raw2, err := bundle.Sign(testPolicyJSONForRoute("fed-rev-2", "/api/v1/rev2", ""), key, bundle.SignOptions{
		Revision: 2,
		Issuer:   "ouroboros-bridge",
		IssuedAt: now.Add(time.Minute),
		TTL:      time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	curNow := now
	curRaw := raw1
	curETag := `"` + b1.PolicySHA256[:16] + `"`
	curRev := uint64(1)
	curID := b1.BundleID
	authFailures := 0
	notModCount := 0

	getNow := func() time.Time {
		mu.Lock()
		t := curNow
		mu.Unlock()
		return t
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/federation/bundle" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if !verifyFedStyleBundleGET(r, key, getNow(), 5*time.Minute) {
			mu.Lock()
			authFailures++
			mu.Unlock()
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		raw := curRaw
		etag := curETag
		rev := curRev
		bid := curID
		mu.Unlock()

		w.Header().Set("ETag", etag)
		w.Header().Set("X-Ouroboros-Bundle-Revision", strconv.FormatUint(rev, 10))
		w.Header().Set("X-Ouroboros-Bundle-ID", bid)
		if r.Header.Get("If-None-Match") == etag {
			mu.Lock()
			notModCount++
			mu.Unlock()
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	var events []string
	puller, err := NewBundlePuller(BundlePullerConfig{
		URL:   srv.URL + "/federation/bundle",
		Key:   key,
		Proxy: proxy,
		Clock: getNow,
		OnEvent: func(event string, _ error) {
			events = append(events, event)
		},
	})
	if err != nil {
		t.Fatalf("NewBundlePuller: %v", err)
	}
	defer puller.CloseIdleConnections()

	checkReq := func(path string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.10")
		proxy.ServeHTTP(rec, req)
		return rec.Code
	}

	// Before first pull: Fail-Open allows /api/v1/rev1?q=evil to origin.
	if code := checkReq("/api/v1/rev1?q=evil"); code != http.StatusOK {
		t.Fatalf("before pull: got %d, want 200 Fail-Open", code)
	}

	// 1. Pull rev 1 -> applied.
	applied, res, err := puller.PullOnce(context.Background())
	if err != nil || !applied || res.Revision != 1 || res.BundleID != b1.BundleID {
		t.Fatalf("pull rev1: applied=%v res=%+v err=%v", applied, res, err)
	}
	if code := checkReq("/api/v1/rev1?q=evil"); code != http.StatusForbidden {
		t.Fatalf("after rev1: /api/v1/rev1?q=evil got %d, want 403", code)
	}
	if code := checkReq("/api/v1/rev2?q=evil"); code != http.StatusOK {
		t.Fatalf("after rev1: /api/v1/rev2?q=evil got %d, want 200", code)
	}
	if proxy.Policy().TokenPrefix != "fed1" {
		t.Fatalf("TokenPrefix=%q, want fed1", proxy.Policy().TokenPrefix)
	}

	// 2. Pull again -> 304 Not Modified.
	applied, res, err = puller.PullOnce(context.Background())
	if err != nil || applied || res != (BundleApplyResult{}) {
		t.Fatalf("pull 304: applied=%v res=%+v err=%v", applied, res, err)
	}
	if notModCount != 1 {
		t.Fatalf("notModCount=%d, want 1", notModCount)
	}

	// 3. Publish rev 2 on server and advance clock -> hot-update switches active enforcement atomically.
	mu.Lock()
	curNow = now.Add(time.Minute)
	curRaw = raw2
	curETag = `"` + b2.PolicySHA256[:16] + `"`
	curRev = 2
	curID = b2.BundleID
	mu.Unlock()

	applied, res, err = puller.PullOnce(context.Background())
	if err != nil || !applied || res.Revision != 2 || res.BundleID != b2.BundleID {
		t.Fatalf("pull rev2: applied=%v res=%+v err=%v", applied, res, err)
	}
	if code := checkReq("/api/v1/rev1?q=evil"); code != http.StatusOK {
		t.Fatalf("after rev2: /api/v1/rev1?q=evil got %d, want 200", code)
	}
	if code := checkReq("/api/v1/rev2?q=evil"); code != http.StatusForbidden {
		t.Fatalf("after rev2: /api/v1/rev2?q=evil got %d, want 403", code)
	}

	st := proxy.Stats()
	if st.BundleRevision != 2 || st.BundlePulls != 3 || st.BundleRejections != 0 || st.PolicyReloads != 2 || st.PolicyReloadErrors != 0 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	if authFailures != 0 {
		t.Fatalf("unexpected authFailures=%d", authFailures)
	}
	if strings.Join(events, ",") != "applied,not_modified,applied" {
		t.Fatalf("unexpected events: %v", events)
	}
}

func TestBundlePullerStaticServerNoETagDedupAndRollbackRejection(t *testing.T) {
	key := testBundleKey()
	now := time.Date(2026, 12, 31, 9, 15, 0, 0, time.UTC)
	proxy := newTestInMemProxy(t, nil)

	_, raw1, err := bundle.Sign(testPolicyJSONForRoute("static-rev-1", "/s1", ""), key, bundle.SignOptions{
		Revision: 1,
		IssuedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Different valid rev 1 bytes (issued 1s later) -> different SHA-256, same revision 1 -> must trigger ErrRollback!
	_, raw1Alt, err := bundle.Sign(testPolicyJSONForRoute("static-rev-1-alt", "/s1-alt", ""), key, bundle.SignOptions{
		Revision: 1,
		IssuedAt: now.Add(time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, raw2, err := bundle.Sign(testPolicyJSONForRoute("static-rev-2", "/s2", ""), key, bundle.SignOptions{
		Revision: 2,
		IssuedAt: now.Add(2 * time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	payload := raw1

	// Static server: always 200 OK with NO ETag header.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		b := payload
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	}))
	defer srv.Close()

	var events []string
	puller, err := NewBundlePuller(BundlePullerConfig{
		URL:   srv.URL + "/static/bundle.json",
		Key:   key,
		Proxy: proxy,
		Clock: func() time.Time { return now.Add(5 * time.Second) },
		OnEvent: func(event string, _ error) {
			events = append(events, event)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer puller.CloseIdleConnections()

	// 1. Initial pull applies rev 1.
	applied, res1, err := puller.PullOnce(context.Background())
	if err != nil || !applied || res1.Revision != 1 {
		t.Fatalf("pull 1: applied=%v res=%+v err=%v", applied, res1, err)
	}

	// 2. Second pull of exact same bytes without ETag -> silent dedup, zero rejection/reload error!
	applied, resDup, err := puller.PullOnce(context.Background())
	if err != nil || applied || resDup != res1 {
		t.Fatalf("pull 2 dedup: applied=%v res=%+v err=%v", applied, resDup, err)
	}
	st := proxy.Stats()
	if st.BundlePulls != 2 || st.BundleRejections != 0 || st.PolicyReloadErrors != 0 || st.PolicyReloads != 1 {
		t.Fatalf("after static dedup: unexpected stats %+v", st)
	}

	// 3. Different bytes at same rev 1 -> NOT deduped, must fail with ErrRollback and preserve rev 1 policy.
	polBefore := proxy.Policy()
	mu.Lock()
	payload = raw1Alt
	mu.Unlock()
	applied, _, err = puller.PullOnce(context.Background())
	if applied || !errors.Is(err, bundle.ErrRollback) {
		t.Fatalf("pull 3 same-rev different-bytes: applied=%v err=%v, want ErrRollback", applied, err)
	}
	if proxy.Policy() != polBefore || proxy.BundleRevision() != 1 {
		t.Fatal("policy changed on same-rev rejection")
	}

	// 4. Advance to rev 2.
	mu.Lock()
	payload = raw2
	mu.Unlock()
	applied, res2, err := puller.PullOnce(context.Background())
	if err != nil || !applied || res2.Revision != 2 {
		t.Fatalf("pull 4 rev2: applied=%v res=%+v err=%v", applied, res2, err)
	}
	polRev2 := proxy.Policy()

	// 5. Rollback to rev 1 -> different SHA-256 from rev 2 -> ErrRollback, rev 2 preserved!
	mu.Lock()
	payload = raw1
	mu.Unlock()
	applied, _, err = puller.PullOnce(context.Background())
	if applied || !errors.Is(err, bundle.ErrRollback) {
		t.Fatalf("pull 5 rollback: applied=%v err=%v, want ErrRollback", applied, err)
	}
	if proxy.Policy() != polRev2 || proxy.BundleRevision() != 2 {
		t.Fatal("rev 2 policy was not preserved on rollback")
	}

	st = proxy.Stats()
	if st.BundleRevision != 2 || st.BundlePulls != 5 || st.BundleRejections != 2 || st.PolicyReloadErrors != 2 || st.PolicyReloads != 2 {
		t.Fatalf("final static stats unexpected: %+v", st)
	}
	if strings.Join(events, ",") != "applied,unchanged,rejected,applied,rejected" {
		t.Fatalf("unexpected events: %v", events)
	}
}

func TestBundlePullerFailSafeOnTamperExpiryOversizedRedirectAndOutage(t *testing.T) {
	key := testBundleKey()
	now := time.Date(2026, 12, 31, 9, 30, 0, 0, time.UTC)
	proxy := newTestInMemProxy(t, nil)

	_, raw1, err := bundle.Sign(testPolicyJSONForRoute("good-rev-1", "/protected", ""), key, bundle.SignOptions{
		Revision: 1,
		IssuedAt: now,
		TTL:      time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, rawExpired, err := bundle.Sign(testPolicyJSONForRoute("exp-rev-2", "/exp", ""), key, bundle.SignOptions{
		Revision: 2,
		IssuedAt: now.Add(-2 * time.Hour),
		TTL:      30 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), raw1...)
	tampered = bytes.Replace(tampered, []byte(`"revision":1`), []byte(`"revision":9`), 1)

	redirectTargetHit := atomic.Int32{}
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHit.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw1)
	}))
	defer redirectTarget.Close()

	var mode atomic.Int32
	// 0=good1, 1=tampered, 2=expired, 3=oversized, 4=http500, 5=http401, 6=redirect302
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(raw1)
		case 1:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(tampered)
		case 2:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(rawExpired)
		case 3:
			w.WriteHeader(http.StatusOK)
			chunk := bytes.Repeat([]byte("A"), 64<<10)
			written := 0
			for written <= bundle.MaxBundleBytes {
				n, err := w.Write(chunk)
				if err != nil {
					return
				}
				written += n
			}
		case 4:
			w.WriteHeader(http.StatusInternalServerError)
		case 5:
			w.WriteHeader(http.StatusUnauthorized)
		case 6:
			http.Redirect(w, r, redirectTarget.URL+"/bundle", http.StatusFound)
		}
	}))
	srvURL := srv.URL + "/federation/bundle"

	puller, err := NewBundlePuller(BundlePullerConfig{
		URL:          srvURL,
		Key:          key,
		Proxy:        proxy,
		FetchTimeout: 2 * time.Second,
		Clock:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer puller.CloseIdleConnections()

	// Apply good rev 1.
	mode.Store(0)
	if applied, _, err := puller.PullOnce(context.Background()); err != nil || !applied {
		t.Fatalf("initial apply failed: applied=%v err=%v", applied, err)
	}
	activePol := proxy.Policy()

	// 1. Tampered -> BundleRejections=1, PolicyReloadErrors=1.
	mode.Store(1)
	if _, _, err := puller.PullOnce(context.Background()); !errors.Is(err, bundle.ErrSignatureInvalid) {
		t.Fatalf("tampered: err=%v, want ErrSignatureInvalid", err)
	}

	// 2. Expired -> BundleRejections=2, PolicyReloadErrors=2.
	mode.Store(2)
	if _, _, err := puller.PullOnce(context.Background()); !errors.Is(err, bundle.ErrExpired) {
		t.Fatalf("expired: err=%v, want ErrExpired", err)
	}

	// 3. Oversized (>8 MiB) -> BundleRejections=3, PolicyReloadErrors=3.
	mode.Store(3)
	if _, _, err := puller.PullOnce(context.Background()); !errors.Is(err, bundle.ErrInvalidBundle) {
		t.Fatalf("oversized: err=%v, want ErrInvalidBundle", err)
	}

	// 4. HTTP 500 -> PolicyReloadErrors=4, BundleRejections stays 3.
	mode.Store(4)
	if _, _, err := puller.PullOnce(context.Background()); err == nil {
		t.Fatal("expected error for HTTP 500")
	}

	// 5. HTTP 401 -> PolicyReloadErrors=5, BundleRejections stays 3.
	mode.Store(5)
	if _, _, err := puller.PullOnce(context.Background()); err == nil {
		t.Fatal("expected error for HTTP 401")
	}

	// 6. HTTP 302 redirect -> NOT followed (ErrUseLastResponse), PolicyReloadErrors=6, BundleRejections stays 3.
	mode.Store(6)
	if _, _, err := puller.PullOnce(context.Background()); err == nil {
		t.Fatal("expected error for HTTP 302 redirect")
	}
	if redirectTargetHit.Load() != 0 {
		t.Fatalf("redirect target was contacted %d times, want 0", redirectTargetHit.Load())
	}

	// 7. Remote server completely down -> PolicyReloadErrors=7, BundleRejections stays 3.
	srv.Close()
	if _, _, err := puller.PullOnce(context.Background()); err == nil {
		t.Fatal("expected network error when remote server is down")
	}

	// Verify old active policy and revision remained completely intact through all failures!
	if proxy.Policy() != activePol || proxy.BundleRevision() != 1 {
		t.Fatalf("Fail-Safe violated: policy or revision changed (rev=%d)", proxy.BundleRevision())
	}
	st := proxy.Stats()
	if st.BundlePulls != 8 || st.BundleRejections != 3 || st.PolicyReloadErrors != 7 || st.PolicyReloads != 1 || st.BundleRevision != 1 {
		t.Fatalf("unexpected stats after failure suite: %+v", st)
	}
}

func TestBundlePullerStartStopZeroGoroutineLeakAndRace(t *testing.T) {
	key := testBundleKey()
	proxy := newTestInMemProxy(t, nil)

	b1, raw1, err := bundle.Sign(testPolicyJSONForRoute("bg-rev-1", "/bg1", ""), key, bundle.SignOptions{
		Revision: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	b2, raw2, err := bundle.Sign(testPolicyJSONForRoute("bg-rev-2", "/bg2", ""), key, bundle.SignOptions{
		Revision: 2,
	})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	curRaw := raw1
	curETag := `"` + b1.BundleID + `"`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !verifyFedStyleBundleGET(r, key, time.Now(), 5*time.Minute) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		raw := curRaw
		etag := curETag
		mu.Unlock()
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	// Allow runtime to settle before taking baseline goroutine count.
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	var appliedEvents atomic.Int32
	var notModEvents atomic.Int32
	puller, err := NewBundlePuller(BundlePullerConfig{
		URL:          srv.URL + "/federation/bundle",
		Key:          key,
		Proxy:        proxy,
		PollInterval: 15 * time.Millisecond,
		FetchTimeout: 2 * time.Second,
		OnEvent: func(event string, _ error) {
			switch event {
			case "applied":
				appliedEvents.Add(1)
			case "not_modified":
				notModEvents.Add(1)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Start concurrent proxy readers under -race while background puller hot-updates policy.
	trafficDone := make(chan struct{})
	var trafficWG sync.WaitGroup
	for g := 0; g < 4; g++ {
		trafficWG.Add(1)
		go func(id int) {
			defer trafficWG.Done()
			for {
				select {
				case <-trafficDone:
					return
				default:
					rec := httptest.NewRecorder()
					path := "/bg1?q=evil"
					if id%2 == 1 {
						path = "/bg2?q=evil"
					}
					req := httptest.NewRequest(http.MethodGet, path, nil)
					req.Header.Set("X-Forwarded-For", "198.51.100.55")
					proxy.ServeHTTP(rec, req)
				}
			}
		}(g)
	}

	stop := puller.Start(context.Background())

	waitFor := func(desc string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s (stats=%+v)", desc, proxy.Stats())
	}

	// Wait for initial pull (rev 1) and at least one 304 poll.
	waitFor("rev 1 applied", func() bool { return proxy.BundleRevision() == 1 })
	waitFor("304 not_modified", func() bool { return notModEvents.Load() >= 1 })

	// Publish rev 2 and wait for automatic background upgrade.
	mu.Lock()
	curRaw = raw2
	curETag = `"` + b2.BundleID + `"`
	mu.Unlock()
	waitFor("rev 2 applied", func() bool { return proxy.BundleRevision() == 2 })

	// Stop traffic and stop puller (twice to prove sync.Once idempotency).
	close(trafficDone)
	trafficWG.Wait()
	stop()
	stop()

	if appliedEvents.Load() != 2 {
		t.Fatalf("appliedEvents=%d, want 2", appliedEvents.Load())
	}
	st := proxy.Stats()
	if st.BundleRevision != 2 || st.BundleRejections != 0 || st.PolicyReloadErrors != 0 {
		t.Fatalf("unexpected stats after Start/stop: %+v", st)
	}

	// Verify zero goroutine leak after stop() + CloseIdleConnections().
	srv.CloseClientConnections()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseGoroutines+1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutine leak detected: baseline=%d after_stop=%d", baseGoroutines, runtime.NumGoroutine())
}
