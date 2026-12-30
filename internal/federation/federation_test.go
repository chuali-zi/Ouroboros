package federation

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testKey() []byte {
	return []byte("0123456789abcdef0123456789abcdef0123456789abcdef")
}

func makeSignedRequest(t *testing.T, key []byte, method, target string, body []byte) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(SignatureHeader, SignBody(key, body))
	return req
}

func mustMarshalEnvelope(t *testing.T, env Envelope) []byte {
	t.Helper()
	b, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return b
}

func TestLoadKeyFile(t *testing.T) {
	dir := t.TempDir()

	// Valid 0600 file (32 bytes, 64 bytes with newline, 128 bytes with CRLF).
	validCases := []struct {
		name    string
		content string
		wantLen int
	}{
		{"min_32", strings.Repeat("a", 32), 32},
		{"mid_64_nl", strings.Repeat("b", 64) + "\n", 64},
		{"max_128_crlf", strings.Repeat("c", 128) + "\r\n", 128},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".key")
			if err := os.WriteFile(p, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := LoadKeyFile(p)
			if err != nil {
				t.Fatalf("LoadKeyFile(%s) failed: %v", tc.name, err)
			}
			if len(got) != tc.wantLen {
				t.Fatalf("len=%d, want %d", len(got), tc.wantLen)
			}
		})
	}

	// Valid 0400 owner read-only file.
	if runtime.GOOS != "windows" {
		roPath := filepath.Join(dir, "ro.key")
		if err := os.WriteFile(roPath, []byte(strings.Repeat("r", 40)+"\n"), 0400); err != nil {
			t.Fatal(err)
		}
		got, err := LoadKeyFile(roPath)
		if err != nil || len(got) != 40 {
			t.Fatalf("0400 key failed: len=%d err=%v", len(got), err)
		}
	}

	// Reject insecure permissions (0644, 0640, 0700).
	if runtime.GOOS != "windows" {
		for _, mode := range []os.FileMode{0644, 0640, 0604, 0700} {
			p := filepath.Join(dir, fmt.Sprintf("bad_%04o.key", mode))
			if err := os.WriteFile(p, []byte(strings.Repeat("x", 48)), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, mode); err != nil {
				t.Fatal(err)
			}
			_, err := LoadKeyFile(p)
			if err == nil || !strings.Contains(err.Error(), "0600") {
				t.Fatalf("mode %04o: expected 0600 permission error, got %v", mode, err)
			}
		}
	}

	// Reject symlink even if target is a valid 0600 key file.
	realKey := filepath.Join(dir, "real.key")
	if err := os.WriteFile(realKey, []byte(strings.Repeat("s", 48)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link.key")
	if err := os.Symlink(realKey, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := LoadKeyFile(linkPath); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection, got %v", err)
	}

	// Reject directory, empty path, missing file.
	if _, err := LoadKeyFile(dir); err == nil {
		t.Fatal("expected error for directory")
	}
	if _, err := LoadKeyFile(""); err == nil {
		t.Fatal("expected error for empty path")
	}
	if _, err := LoadKeyFile(filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("expected error for missing file")
	}

	// Reject invalid lengths: 31, whitespace-only 40, 129, 256.
	badLengths := []struct {
		name    string
		content string
	}{
		{"too_short_31", strings.Repeat("k", 31)},
		{"spaces_40", strings.Repeat(" ", 40)},
		{"too_long_129", strings.Repeat("k", 129)},
		{"oversize_256", strings.Repeat("k", 256)},
	}
	for _, tc := range badLengths {
		p := filepath.Join(dir, tc.name+".key")
		if err := os.WriteFile(p, []byte(tc.content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadKeyFile(p); err == nil {
			t.Fatalf("%s: expected length/size error", tc.name)
		}
	}
}

func TestSignAndVerifySignature(t *testing.T) {
	key := testKey()
	body := []byte(`{"schema_version":"ouroboros-fed-v1","node_id":"node-a"}`)

	sig := SignBody(key, body)
	if !strings.HasPrefix(sig, "sha256=") || len(sig) != 7+64 {
		t.Fatalf("unexpected signature format: %q", sig)
	}
	if !VerifySignature(key, body, sig) {
		t.Fatal("expected valid signature to verify")
	}
	if !VerifySignature(key, body, "sha256="+strings.ToUpper(sig[7:])) {
		t.Fatal("expected uppercase hex signature to verify")
	}

	// Empty key never signs or verifies.
	if SignBody(nil, body) != "" {
		t.Fatal("expected empty signature for nil key")
	}
	if VerifySignature(nil, body, sig) {
		t.Fatal("expected nil key to fail verification")
	}

	// Tampered body, wrong key, malformed headers.
	if VerifySignature(key, append(body, ' '), sig) {
		t.Fatal("tampered body must fail")
	}
	wrongKey := append([]byte(nil), key...)
	wrongKey[0] ^= 0xff
	if VerifySignature(wrongKey, body, sig) {
		t.Fatal("wrong key must fail")
	}
	for _, badSig := range []string{
		"",
		"sha1=" + sig[7:],
		sig[:len(sig)-2],
		sig + "00",
		"sha256=" + strings.Repeat("z", 64),
	} {
		if VerifySignature(key, body, badSig) {
			t.Fatalf("expected invalid signature %q to fail", badSig)
		}
	}
}

func TestNewHubValidationAndPeerNormalization(t *testing.T) {
	key := testKey()

	// Invalid NodeID cases.
	for _, badNode := range []string{"", "   ", "node with space", "node\n1", strings.Repeat("n", 129)} {
		if _, err := NewHub(Config{NodeID: badNode, SharedKey: key}); err == nil {
			t.Fatalf("expected error for NodeID %q", badNode)
		}
	}

	// Invalid key length cases.
	if _, err := NewHub(Config{NodeID: "node-a", SharedKey: bytes.Repeat([]byte("a"), MinKeyBytes-1)}); err == nil {
		t.Fatal("expected error for short key")
	}
	if _, err := NewHub(Config{NodeID: "node-a", SharedKey: bytes.Repeat([]byte("a"), MaxKeyBytes+1)}); err == nil {
		t.Fatal("expected error for oversized key")
	}

	// Peer URL normalization and deduplication.
	rawKey := append([]byte(nil), key...)
	hub, err := NewHub(Config{
		NodeID:    "node-a",
		SharedKey: rawKey,
		Peers: []string{
			" ",
			"HTTP://127.0.0.1:9443",
			"http://127.0.0.1:9443/",
			"http://127.0.0.1:9443/federation/ingest",
			"https://peer-b.internal:8443/custom/ingest",
		},
	})
	if err != nil {
		t.Fatalf("NewHub failed: %v", err)
	}
	// Mutating caller's slice must not affect Hub's copy.
	rawKey[0] ^= 0xff
	if !bytes.Equal(hub.sharedKey, key) {
		t.Fatal("Hub must defensively copy SharedKey")
	}
	if hub.NodeID() != "node-a" {
		t.Fatalf("NodeID=%q, want node-a", hub.NodeID())
	}
	wantPeers := []string{
		"http://127.0.0.1:9443/federation/ingest",
		"https://peer-b.internal:8443/custom/ingest",
	}
	if len(hub.peers) != len(wantPeers) || hub.peers[0] != wantPeers[0] || hub.peers[1] != wantPeers[1] {
		t.Fatalf("normalized peers=%v, want %v", hub.peers, wantPeers)
	}

	// Invalid peer URLs.
	for _, badPeer := range []string{
		"://broken",
		"ftp://peer:21/federation/ingest",
		"http:///federation/ingest",
		"http://user:pass@127.0.0.1:9443",
		"http://127.0.0.1:9443/federation/ingest?x=1",
		"http://127.0.0.1:9443/federation/ingest?",
		"http://127.0.0.1:9443/federation/ingest#frag",
	} {
		if _, err := NewHub(Config{NodeID: "node-a", SharedKey: key, Peers: []string{badPeer}}); err == nil {
			t.Fatalf("expected error for bad peer %q", badPeer)
		}
	}

	// Exceeding MaxPeers (32).
	tooMany := make([]string, MaxPeers+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("http://127.0.0.1:%d", 10000+i)
	}
	if _, err := NewHub(Config{NodeID: "node-a", SharedKey: key, Peers: tooMany}); err == nil {
		t.Fatal("expected error for > MaxPeers")
	}

	// Nil hub receiver safety.
	var nilHub *Hub
	if nilHub.NodeID() != "" || nilHub.ActiveCount() != 0 || nilHub.Enqueue(PeerVerdict{IP: "198.51.100.1", RecommendedTier: "L4"}) {
		t.Fatal("nil Hub methods should safely return zero values")
	}
	if _, ok := nilHub.Lookup("198.51.100.1"); ok {
		t.Fatal("nil Hub Lookup should return false")
	}
	if nilHub.Stats().NodeID != "" {
		t.Fatal("nil Hub Stats should be empty")
	}
	if err := nilHub.StartPusher(context.Background()); err == nil {
		t.Fatal("nil Hub StartPusher should return error")
	}
}

func TestIngestHTTPContract(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	key := testKey()
	hub, err := NewHub(Config{
		NodeID:    "node-b",
		SharedKey: key,
		Clock:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	h := hub.Handler()

	validBody := mustMarshalEnvelope(t, Envelope{
		SchemaVersion: SchemaVersion,
		NodeID:        "node-a",
		SentAt:        now,
		Nonce:         "0123456789abcdef0123456789abcdef",
		Verdicts: []PeerVerdict{
			{IP: "198.51.100.10", RecommendedTier: "L4", Action: "contain", MaxSeverity: "critical"},
		},
	})

	// 404 on wrong paths.
	for _, p := range []string{"/", "/federation", "/federation/ingest/", "/other"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, makeSignedRequest(t, key, http.MethodPost, p, validBody))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("path %q: status=%d, want 404", p, rec.Code)
		}
	}

	// 400 on query string (including bare '?').
	for _, target := range []string{IngestPath + "?a=1", IngestPath + "?"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, makeSignedRequest(t, key, http.MethodPost, target, validBody))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("target %q: status=%d, want 400", target, rec.Code)
		}
	}

	// 405 on non-POST with Allow: POST.
	for _, m := range []string{http.MethodGet, http.MethodPut, http.MethodDelete, http.MethodHead} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, makeSignedRequest(t, key, m, IngestPath, nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("method %s: status=%d, want 405", m, rec.Code)
		}
		if got := rec.Header().Get("Allow"); got != http.MethodPost {
			t.Fatalf("method %s: Allow=%q, want POST", m, got)
		}
	}

	// 413 on body > 256 KiB (must NOT increment AuthFailures).
	bigBody := bytes.Repeat([]byte("a"), MaxIngestBodyBytes+1)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, IngestPath, bytes.NewReader(bigBody))
	req.ContentLength = -1 // exercise streaming LimitReader path too
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: status=%d, want 413", rec.Code)
	}
	// Also test ContentLength fast-path.
	recCL := httptest.NewRecorder()
	reqCL := httptest.NewRequest(http.MethodPost, IngestPath, bytes.NewReader(bigBody))
	h.ServeHTTP(recCL, reqCL)
	if recCL.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized ContentLength: status=%d, want 413", recCL.Code)
	}
	if hub.Stats().AuthFailures != 0 {
		t.Fatalf("413 must not increment AuthFailures, got %d", hub.Stats().AuthFailures)
	}

	// 401 on missing, bad, or duplicate signature headers.
	badSigReqs := []*http.Request{
		httptest.NewRequest(http.MethodPost, IngestPath, bytes.NewReader(validBody)),
		func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, IngestPath, bytes.NewReader(validBody))
			r.Header.Set(SignatureHeader, "sha256="+strings.Repeat("0", 64))
			return r
		}(),
		func() *http.Request {
			r := makeSignedRequest(t, key, http.MethodPost, IngestPath, validBody)
			r.Header.Add(SignatureHeader, SignBody(key, validBody))
			return r
		}(),
	}
	for i, r := range badSigReqs {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("badSig[%d]: status=%d, want 401", i, rec.Code)
		}
	}
	if got := hub.Stats().AuthFailures; got != uint64(len(badSigReqs)) {
		t.Fatalf("AuthFailures=%d, want %d", got, len(badSigReqs))
	}

	// 400 on malformed JSON / schema / batch / nonce / verdict fields.
	tooManyVerdicts := make([]PeerVerdict, MaxBatchSize+1)
	for i := range tooManyVerdicts {
		tooManyVerdicts[i] = PeerVerdict{IP: fmt.Sprintf("198.51.100.%d", (i%200)+1), RecommendedTier: "L2"}
	}
	badPayloads := [][]byte{
		[]byte(``),
		[]byte(`[]`),
		[]byte(`{invalid`),
		{0xff, 0xfe, '{', '}'},
		append(append([]byte(nil), validBody...), []byte(`{}`)...),
		[]byte(`{"schema_version":"ouroboros-fed-v1","node_id":"node-a","sent_at":"2026-12-30T12:00:00Z","nonce":"0123456789abcdef","unknown":true,"verdicts":[{"ip":"198.51.100.1","recommended_tier":"L4"}]}`),
		mustMarshalEnvelope(t, Envelope{SchemaVersion: "wrong-v0", NodeID: "node-a", SentAt: now, Nonce: "0123456789abcdef", Verdicts: []PeerVerdict{{IP: "198.51.100.1", RecommendedTier: "L4"}}}),
		mustMarshalEnvelope(t, Envelope{SchemaVersion: SchemaVersion, NodeID: "", SentAt: now, Nonce: "0123456789abcdef", Verdicts: []PeerVerdict{{IP: "198.51.100.1", RecommendedTier: "L4"}}}),
		mustMarshalEnvelope(t, Envelope{SchemaVersion: SchemaVersion, NodeID: "node-a", Nonce: "0123456789abcdef", Verdicts: []PeerVerdict{{IP: "198.51.100.1", RecommendedTier: "L4"}}}),
		mustMarshalEnvelope(t, Envelope{SchemaVersion: SchemaVersion, NodeID: "node-a", SentAt: now, Nonce: "short15chars123", Verdicts: []PeerVerdict{{IP: "198.51.100.1", RecommendedTier: "L4"}}}),
		mustMarshalEnvelope(t, Envelope{SchemaVersion: SchemaVersion, NodeID: "node-a", SentAt: now, Nonce: strings.Repeat("a", 65), Verdicts: []PeerVerdict{{IP: "198.51.100.1", RecommendedTier: "L4"}}}),
		mustMarshalEnvelope(t, Envelope{SchemaVersion: SchemaVersion, NodeID: "node-a", SentAt: now, Nonce: "01234567 9abcdef", Verdicts: []PeerVerdict{{IP: "198.51.100.1", RecommendedTier: "L4"}}}),
		mustMarshalEnvelope(t, Envelope{SchemaVersion: SchemaVersion, NodeID: "node-a", SentAt: now, Nonce: "0123456789abcdef", Verdicts: nil}),
		mustMarshalEnvelope(t, Envelope{SchemaVersion: SchemaVersion, NodeID: "node-a", SentAt: now, Nonce: "0123456789abcdef", Verdicts: tooManyVerdicts}),
		mustMarshalEnvelope(t, Envelope{SchemaVersion: SchemaVersion, NodeID: "node-a", SentAt: now, Nonce: "0123456789abcdef", Verdicts: []PeerVerdict{{IP: "not-an-ip", RecommendedTier: "L4"}}}),
		mustMarshalEnvelope(t, Envelope{SchemaVersion: SchemaVersion, NodeID: "node-a", SentAt: now, Nonce: "0123456789abcdef", Verdicts: []PeerVerdict{{IP: "fe80::1%eth0", RecommendedTier: "L4"}}}),
		mustMarshalEnvelope(t, Envelope{SchemaVersion: SchemaVersion, NodeID: "node-a", SentAt: now, Nonce: "0123456789abcdef", Verdicts: []PeerVerdict{{IP: "198.51.100.1", RecommendedTier: "L5"}}}),
		mustMarshalEnvelope(t, Envelope{SchemaVersion: SchemaVersion, NodeID: "node-a", SentAt: now, Nonce: "0123456789abcdef", Verdicts: []PeerVerdict{{IP: "198.51.100.1", RecommendedTier: "L4", Depth: -1}}}),
		mustMarshalEnvelope(t, Envelope{SchemaVersion: SchemaVersion, NodeID: "node-a", SentAt: now, Nonce: "0123456789abcdef", Verdicts: []PeerVerdict{{IP: "198.51.100.1", RecommendedTier: "L4", OriginNodeID: "bad node"}}}),
		mustMarshalEnvelope(t, Envelope{SchemaVersion: SchemaVersion, NodeID: "node-a", SentAt: now, Nonce: "0123456789abcdef", Verdicts: []PeerVerdict{{IP: "198.51.100.1", RecommendedTier: "L4", CampaignID: "bad\x00id"}}}),
	}
	for i, body := range badPayloads {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, makeSignedRequest(t, key, http.MethodPost, IngestPath, body))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("badPayload[%d]: status=%d, want 400 (body=%s)", i, rec.Code, rec.Body.String())
		}
	}
}

func TestIngestReplayAndClockSkew(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	key := testKey()
	hub, err := NewHub(Config{
		NodeID:    "node-b",
		SharedKey: key,
		Clock:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	h := hub.Handler()

	send := func(sentAt time.Time, nonce string) int {
		body := mustMarshalEnvelope(t, Envelope{
			SchemaVersion: SchemaVersion,
			NodeID:        "node-a",
			SentAt:        sentAt,
			Nonce:         nonce,
			Verdicts:      []PeerVerdict{{IP: "198.51.100.22", RecommendedTier: "L3"}},
		})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, makeSignedRequest(t, key, http.MethodPost, IngestPath, body))
		return rec.Code
	}

	// Exact ±5m clock skew boundary accepted.
	if code := send(now.Add(-MaxClockSkew), "nonce-boundary-past-01"); code != http.StatusOK {
		t.Fatalf("-5m boundary: status=%d, want 200", code)
	}
	if code := send(now.Add(MaxClockSkew), "nonce-boundary-futr-02"); code != http.StatusOK {
		t.Fatalf("+5m boundary: status=%d, want 200", code)
	}

	// Beyond ±5m rejected with 409 (including extreme dates that overflow time.Duration).
	skewCases := []time.Time{
		now.Add(-MaxClockSkew - time.Second),
		now.Add(MaxClockSkew + time.Second),
		time.Date(1, 1, 1, 0, 0, 1, 0, time.UTC),
		time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
	}
	for i, ts := range skewCases {
		if code := send(ts, fmt.Sprintf("nonce-skew-case-%04d", i)); code != http.StatusConflict {
			t.Fatalf("skew[%d] (%s): status=%d, want 409", i, ts, code)
		}
	}

	// Exact nonce replay rejected with 409.
	if code := send(now, "nonce-replay-target-1"); code != http.StatusOK {
		t.Fatalf("first send: status=%d, want 200", code)
	}
	if code := send(now, "nonce-replay-target-1"); code != http.StatusConflict {
		t.Fatalf("replay send: status=%d, want 409", code)
	}
	if got := hub.Stats().ReplayRejected; got != uint64(len(skewCases)+1) {
		t.Fatalf("ReplayRejected=%d, want %d", got, len(skewCases)+1)
	}

	// Verify nonce ring bounds at NonceRingCap (4096): after 4096 fresh nonces,
	// the oldest nonce is evicted cleanly without unbounded map growth.
	hub2, err := NewHub(Config{
		NodeID:    "node-b",
		SharedKey: key,
		Clock:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	firstNonce := "ring-nonce-00000000"
	if hub2.nonces.seenOrAdd(firstNonce) {
		t.Fatal("first insert should not be seen")
	}
	if !hub2.nonces.seenOrAdd(firstNonce) {
		t.Fatal("duplicate insert must be seen")
	}
	for i := 1; i < NonceRingCap; i++ {
		if hub2.nonces.seenOrAdd(fmt.Sprintf("ring-nonce-%08d", i)) {
			t.Fatalf("unexpected collision at %d", i)
		}
	}
	if len(hub2.nonces.set) != NonceRingCap {
		t.Fatalf("nonce set len=%d, want %d", len(hub2.nonces.set), NonceRingCap)
	}
	// Inserting one more evicts firstNonce.
	if hub2.nonces.seenOrAdd("ring-nonce-overflow1") {
		t.Fatal("overflow nonce should be fresh")
	}
	if len(hub2.nonces.set) != NonceRingCap {
		t.Fatalf("nonce set exceeded cap: %d", len(hub2.nonces.set))
	}
	if hub2.nonces.seenOrAdd(firstNonce) {
		t.Fatal("evicted oldest nonce should no longer be present")
	}
}

func TestIngestLoopPrevention(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	key := testKey()
	var callbackCalls atomic.Int32
	hub, err := NewHub(Config{
		NodeID:    "node-self",
		SharedKey: key,
		Clock:     func() time.Time { return now },
		OnPeerVerdict: func(PeerVerdict) {
			callbackCalls.Add(1)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := hub.Handler()

	// 1. Envelope from self -> 200 silently ignored, LoopIgnored++, table untouched.
	selfBody := mustMarshalEnvelope(t, Envelope{
		SchemaVersion: SchemaVersion,
		NodeID:        "node-self",
		SentAt:        now,
		Nonce:         "self-loop-nonce-0001",
		Verdicts:      []PeerVerdict{{IP: "198.51.100.99", RecommendedTier: "L4"}},
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, makeSignedRequest(t, key, http.MethodPost, IngestPath, selfBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("self-loop status=%d, want 200", rec.Code)
	}
	if _, ok := hub.Lookup("198.51.100.99"); ok {
		t.Fatal("self-loop verdict must not be stored")
	}
	if callbackCalls.Load() != 0 {
		t.Fatalf("callback called %d times on self-loop", callbackCalls.Load())
	}
	st := hub.Stats()
	if st.LoopIgnored != 1 || st.EnvelopesRecv != 0 || st.VerdictsIngested != 0 {
		t.Fatalf("unexpected stats after self-loop: %+v", st)
	}

	// 2. Envelope from peer containing a relayed verdict with OriginNodeID == self
	// plus a legitimate peer verdict: self-origin skipped, peer verdict ingested.
	mixedBody := mustMarshalEnvelope(t, Envelope{
		SchemaVersion: SchemaVersion,
		NodeID:        "node-peer",
		SentAt:        now,
		Nonce:         "mixed-loop-nonce-002",
		Verdicts: []PeerVerdict{
			{IP: "198.51.100.100", OriginNodeID: "node-self", RecommendedTier: "L4"},
			{IP: "198.51.100.101", OriginNodeID: "node-peer", RecommendedTier: "L3"},
		},
	})
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, makeSignedRequest(t, key, http.MethodPost, IngestPath, mixedBody))
	if rec2.Code != http.StatusOK {
		t.Fatalf("mixed status=%d, want 200", rec2.Code)
	}
	if _, ok := hub.Lookup("198.51.100.100"); ok {
		t.Fatal("relayed self-origin verdict must be ignored")
	}
	got, ok := hub.Lookup("198.51.100.101")
	if !ok || got.RecommendedTier != "L3" || got.OriginNodeID != "node-peer" {
		t.Fatalf("expected peer verdict ingested, got ok=%v v=%+v", ok, got)
	}
	st2 := hub.Stats()
	if st2.LoopIgnored != 2 || st2.EnvelopesRecv != 1 || st2.VerdictsIngested != 1 || callbackCalls.Load() != 1 {
		t.Fatalf("unexpected stats after mixed ingest: %+v callbacks=%d", st2, callbackCalls.Load())
	}
}

func TestMergeTableSemanticsAndCallbackLockSafety(t *testing.T) {
	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	getTime := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	key := testKey()
	var (
		hub      *Hub
		promoted []PeerVerdict
	)
	var err error
	hub, err = NewHub(Config{
		NodeID:     "node-b",
		SharedKey:  key,
		VerdictTTL: 10 * time.Minute,
		Clock:      getTime,
		OnPeerVerdict: func(v PeerVerdict) {
			// Verify Hub.mu is released before callback: re-entrant Lookup, ActiveCount,
			// Stats must NOT deadlock, and Enqueue of a foreign verdict must be rejected.
			if got, ok := hub.Lookup(v.IP); !ok || got.RecommendedTier != v.RecommendedTier {
				t.Errorf("re-entrant Lookup mismatch: ok=%v got=%+v want=%+v", ok, got, v)
			}
			_ = hub.ActiveCount()
			_ = hub.Stats()
			if hub.Enqueue(v) {
				t.Errorf("re-entrant Enqueue of foreign verdict %+v must be rejected", v)
			}
			promoted = append(promoted, v)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := hub.Handler()

	nonceSeq := 0
	post := func(verdicts ...PeerVerdict) {
		t.Helper()
		nonceSeq++
		body := mustMarshalEnvelope(t, Envelope{
			SchemaVersion: SchemaVersion,
			NodeID:        "node-a",
			SentAt:        getTime(),
			Nonce:         fmt.Sprintf("merge-nonce-%08d", nonceSeq),
			Verdicts:      verdicts,
		})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, makeSignedRequest(t, key, http.MethodPost, IngestPath, body))
		if rec.Code != http.StatusOK {
			t.Fatalf("ingest failed: status=%d body=%s", rec.Code, rec.Body.String())
		}
	}

	// 1. Insert L2 with IPv4-mapped IPv6 and far-future expiry (clamped to 10m).
	post(PeerVerdict{
		IP:              "::ffff:198.51.100.7",
		RecommendedTier: "L2",
		ExpiresAt:       getTime().Add(24 * time.Hour),
	})
	v, ok := hub.Lookup("198.51.100.7")
	if !ok || v.IP != "198.51.100.7" || v.RecommendedTier != "L2" || v.Action != "tarpit" || v.OriginNodeID != "node-a" {
		t.Fatalf("unexpected initial verdict: ok=%v v=%+v", ok, v)
	}
	if !v.ExpiresAt.Equal(getTime().Add(10 * time.Minute)) {
		t.Fatalf("far-future expiry not clamped: got %s, want %s", v.ExpiresAt, getTime().Add(10*time.Minute))
	}
	if len(promoted) != 1 {
		t.Fatalf("expected 1 callback, got %d", len(promoted))
	}

	// 2. Lower tier L1 must NOT downgrade L2 and must NOT invoke callback.
	post(PeerVerdict{IP: "198.51.100.7", RecommendedTier: "L1"})
	v, _ = hub.Lookup("198.51.100.7")
	if v.RecommendedTier != "L2" || len(promoted) != 1 {
		t.Fatalf("lower tier should not downgrade or trigger callback: v=%+v promoted=%d", v, len(promoted))
	}

	// 3. Same tier L2 with later expiry (after 2m) extends expiry WITHOUT invoking callback.
	advance(2 * time.Minute)
	laterExp := getTime().Add(10 * time.Minute)
	post(PeerVerdict{IP: "198.51.100.7", RecommendedTier: "L2", Depth: 3, ExpiresAt: laterExp})
	v, _ = hub.Lookup("198.51.100.7")
	if !v.ExpiresAt.Equal(laterExp) || v.Depth != 3 || len(promoted) != 1 {
		t.Fatalf("same-tier refresh failed: v=%+v promoted=%d", v, len(promoted))
	}

	// 4. Same tier L2 with earlier expiry keeps later expiry.
	post(PeerVerdict{IP: "198.51.100.7", RecommendedTier: "L2", ExpiresAt: getTime().Add(1 * time.Minute)})
	v, _ = hub.Lookup("198.51.100.7")
	if !v.ExpiresAt.Equal(laterExp) {
		t.Fatalf("same-tier earlier expiry shortened TTL: got %s want %s", v.ExpiresAt, laterExp)
	}

	// 5. Higher tier L4 promotes L2 -> L4, invokes callback, preserves later expiry.
	post(PeerVerdict{IP: "198.51.100.7", RecommendedTier: "L4", Correlations: 2, ExpiresAt: getTime().Add(1 * time.Minute)})
	v, _ = hub.Lookup("198.51.100.7")
	if v.RecommendedTier != "L4" || v.Action != "contain" || !v.ExpiresAt.Equal(laterExp) || len(promoted) != 2 {
		t.Fatalf("tier promotion failed: v=%+v promoted=%d", v, len(promoted))
	}

	// 6. Lower tier L3 after L4 must NOT downgrade.
	post(PeerVerdict{IP: "198.51.100.7", RecommendedTier: "L3"})
	v, _ = hub.Lookup("198.51.100.7")
	if v.RecommendedTier != "L4" || len(promoted) != 2 {
		t.Fatalf("L3 downgraded L4: v=%+v promoted=%d", v, len(promoted))
	}

	// 7. Already-expired incoming verdict is ignored.
	post(PeerVerdict{IP: "198.51.100.88", RecommendedTier: "L4", ExpiresAt: getTime().Add(-time.Second)})
	if _, ok := hub.Lookup("198.51.100.88"); ok {
		t.Fatal("already-expired verdict should not be stored")
	}

	// 8. Same IP twice in a single batch (L2 then L4) triggers one coalesced L4 callback.
	post(
		PeerVerdict{IP: "198.51.100.9", RecommendedTier: "L2"},
		PeerVerdict{IP: "198.51.100.9", RecommendedTier: "L4"},
	)
	if len(promoted) != 3 || promoted[2].IP != "198.51.100.9" || promoted[2].RecommendedTier != "L4" {
		t.Fatalf("batch coalesce mismatch: %+v", promoted)
	}

	// 9. Advance past TTL: Lookup returns false, ActiveCount drops to 0, re-insert fires callback.
	advance(11 * time.Minute)
	if _, ok := hub.Lookup("198.51.100.7"); ok {
		t.Fatal("expired verdict should not be found")
	}
	if got := hub.ActiveCount(); got != 0 {
		t.Fatalf("ActiveCount=%d, want 0 after expiry", got)
	}
	post(PeerVerdict{IP: "198.51.100.7", RecommendedTier: "L2"})
	if len(promoted) != 4 {
		t.Fatalf("re-insert after expiry should invoke callback, got %d", len(promoted))
	}
}

func TestPeerTableCapacityEviction(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	hub, err := NewHub(Config{
		NodeID:    "node-cap",
		SharedKey: testKey(),
		Clock:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	const overflow = 200
	total := PeerTableCap + overflow
	hub.mu.Lock()
	for i := 0; i < total; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		hub.mergeOneLocked(PeerVerdict{
			IP:              ip,
			OriginNodeID:    "node-a",
			RecommendedTier: "L3",
			Action:          "shadow_divert",
			ObservedAt:      now,
			ExpiresAt:       now.Add(10 * time.Minute),
		}, now)
	}
	hub.mu.Unlock()

	if got := hub.ActiveCount(); got != PeerTableCap {
		t.Fatalf("ActiveCount=%d, want %d", got, PeerTableCap)
	}
	// Oldest entry (index 0) must be evicted; newest entry must remain.
	if _, ok := hub.Lookup("10.0.0.0"); ok {
		t.Fatal("oldest IP 10.0.0.0 should have been evicted")
	}
	newestIdx := total - 1
	newestIP := fmt.Sprintf("10.%d.%d.%d", (newestIdx>>16)&0xff, (newestIdx>>8)&0xff, newestIdx&0xff)
	if _, ok := hub.Lookup(newestIP); !ok {
		t.Fatalf("newest IP %s should still be present", newestIP)
	}
}

func TestOutboundEnqueueAndOutboxCap(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	hub, err := NewHub(Config{
		NodeID:    "node-a",
		SharedKey: testKey(),
		Peers:     []string{"http://127.0.0.1:19443"},
		Clock:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Reject foreign OriginNodeID (independent anti-broadcast-storm guard).
	if hub.Enqueue(PeerVerdict{IP: "198.51.100.1", OriginNodeID: "node-b", RecommendedTier: "L4"}) {
		t.Fatal("Enqueue must reject foreign OriginNodeID")
	}
	if hub.Stats().LoopIgnored != 1 {
		t.Fatalf("LoopIgnored=%d, want 1", hub.Stats().LoopIgnored)
	}

	// Reject invalid IP / tier.
	if hub.Enqueue(PeerVerdict{IP: "bad-ip", RecommendedTier: "L4"}) {
		t.Fatal("Enqueue must reject invalid IP")
	}
	if hub.Enqueue(PeerVerdict{IP: "198.51.100.1", RecommendedTier: "L9"}) {
		t.Fatal("Enqueue must reject invalid tier")
	}

	// Fill outbox completely (1024 entries), then verify 1025th drops immediately without blocking.
	for i := 0; i < DefaultOutboxCap; i++ {
		ip := fmt.Sprintf("198.51.%d.%d", (i>>8)&0xff, i&0xff)
		if !hub.Enqueue(PeerVerdict{IP: ip, RecommendedTier: "L4"}) {
			t.Fatalf("Enqueue %d failed unexpectedly", i)
		}
	}
	if hub.Enqueue(PeerVerdict{IP: "203.0.113.1", RecommendedTier: "L4"}) {
		t.Fatal("1025th Enqueue must return false when outbox is full")
	}
	if got := hub.Stats().Dropped; got != 1 {
		t.Fatalf("Dropped=%d, want 1", got)
	}
}

func TestPusherBatchingRedirectAndTimeout(t *testing.T) {
	key := testKey()

	// 1. Batch splitting: 130 verdicts must split into <= 64 verdicts per HTTP envelope.
	var (
		batchMu    sync.Mutex
		batchSizes []int
		totalRecv  int
	)
	batchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !VerifySignature(key, body, r.Header.Get(SignatureHeader)) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var env Envelope
		if err := json.Unmarshal(body, &env); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		batchMu.Lock()
		batchSizes = append(batchSizes, len(env.Verdicts))
		totalRecv += len(env.Verdicts)
		batchMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer batchSrv.Close()

	hub, err := NewHub(Config{
		NodeID:       "node-batch",
		SharedKey:    key,
		Peers:        []string{batchSrv.URL},
		PushInterval: 15 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	const count = 130
	for i := 0; i < count; i++ {
		if !hub.Enqueue(PeerVerdict{
			IP:              fmt.Sprintf("198.51.100.%d", (i%250)+1),
			RecommendedTier: "L4",
		}) {
			t.Fatalf("enqueue %d failed", i)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- hub.StartPusher(ctx)
	}()

	// Verify second concurrent StartPusher fails cleanly.
	deadline := time.Now().Add(2 * time.Second)
	for !hub.pusherRunning.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if err := hub.StartPusher(ctx); err == nil {
		t.Fatal("expected error on duplicate StartPusher")
	}

	for time.Now().Before(deadline) {
		batchMu.Lock()
		n := totalRecv
		batchMu.Unlock()
		if n >= count {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("StartPusher returned unexpected error: %v", err)
	}

	batchMu.Lock()
	defer batchMu.Unlock()
	if totalRecv != count {
		t.Fatalf("totalRecv=%d, want %d (batches=%v)", totalRecv, count, batchSizes)
	}
	if len(batchSizes) < 3 {
		t.Fatalf("expected at least 3 batches for 130 verdicts, got %v", batchSizes)
	}
	for _, sz := range batchSizes {
		if sz < 1 || sz > MaxBatchSize {
			t.Fatalf("batch size %d out of 1..%d", sz, MaxBatchSize)
		}
	}

	// 2. Redirect refusal (CheckRedirect: ErrUseLastResponse) + timeout isolation across peers.
	var evilHits atomic.Int32
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evilSrv.URL+IngestPath, http.StatusFound)
	}))
	defer redirSrv.Close()

	stopSlow := make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-stopSlow:
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer func() {
		close(stopSlow)
		slowSrv.Close()
	}()

	var okHits atomic.Int32
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		okHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()

	hub2, err := NewHub(Config{
		NodeID:       "node-redir",
		SharedKey:    key,
		Peers:        []string{redirSrv.URL, slowSrv.URL, okSrv.URL},
		PushTimeout:  120 * time.Millisecond,
		PushInterval: 15 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	hub2.Enqueue(PeerVerdict{IP: "203.0.113.5", RecommendedTier: "L4"})

	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() { done2 <- hub2.StartPusher(ctx2) }()

	deadline2 := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline2) {
		st := hub2.Stats()
		if st.EnvelopesSent >= 1 && st.PushErrors >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel2()
	if err := <-done2; err != nil {
		t.Fatalf("hub2 StartPusher err=%v", err)
	}
	if evilHits.Load() != 0 {
		t.Fatalf("redirect target was followed %d times!", evilHits.Load())
	}
	if okHits.Load() != 1 {
		t.Fatalf("healthy peer hits=%d, want 1", okHits.Load())
	}
	st2 := hub2.Stats()
	if st2.EnvelopesSent != 1 || st2.PushErrors < 2 {
		t.Fatalf("expected 1 sent and >=2 push errors (redirect+timeout), got %+v", st2)
	}

	// 3. Receive-only Hub (no peers) StartPusher exits cleanly on ctx cancel.
	rxHub, err := NewHub(Config{NodeID: "node-rx", SharedKey: key})
	if err != nil {
		t.Fatal(err)
	}
	ctx3, cancel3 := context.WithCancel(context.Background())
	cancel3()
	if err := rxHub.StartPusher(ctx3); err != nil {
		t.Fatalf("rxHub StartPusher err=%v", err)
	}
}

func TestDualNodeRealHTTPFederationSync(t *testing.T) {
	// Load shared key through LoadKeyFile from a 0600 file (full production path).
	keyFile := filepath.Join(t.TempDir(), "federation.key")
	if err := os.WriteFile(keyFile, []byte("ouroboros-v4-shared-hmac-secret-key-0123456789abcdef\n"), 0600); err != nil {
		t.Fatal(err)
	}
	sharedKey, err := LoadKeyFile(keyFile)
	if err != nil {
		t.Fatalf("LoadKeyFile: %v", err)
	}

	var (
		hubA, hubB *Hub
		srvA, srvB *httptest.Server
		gotOnB     = make(chan PeerVerdict, 8)
		gotOnA     = make(chan PeerVerdict, 8)
	)

	// Start placeholder servers first so both nodes know each other's URLs.
	var handlerA, handlerB atomic.Pointer[http.Handler]
	srvA = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		(*handlerA.Load()).ServeHTTP(w, r)
	}))
	defer srvA.Close()
	srvB = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		(*handlerB.Load()).ServeHTTP(w, r)
	}))
	defer srvB.Close()

	hubA, err = NewHub(Config{
		NodeID:       "node-a",
		SharedKey:    sharedKey,
		Peers:        []string{srvB.URL}, // relies on automatic /federation/ingest completion
		PushInterval: 15 * time.Millisecond,
		OnPeerVerdict: func(v PeerVerdict) {
			// Deliberately attempt re-broadcasting peer verdict to prove anti-storm guard.
			if hubA.Enqueue(v) {
				t.Errorf("node-a must refuse to re-enqueue peer verdict from %s", v.OriginNodeID)
			}
			gotOnA <- v
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	hubB, err = NewHub(Config{
		NodeID:       "node-b",
		SharedKey:    sharedKey,
		Peers:        []string{srvA.URL + "/"}, // trailing slash also auto-completes
		PushInterval: 15 * time.Millisecond,
		OnPeerVerdict: func(v PeerVerdict) {
			// Deliberately attempt re-broadcasting peer verdict back to node-a.
			if hubB.Enqueue(v) {
				t.Errorf("node-b must refuse to re-enqueue peer verdict from %s", v.OriginNodeID)
			}
			gotOnB <- v
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	hA := hubA.Handler()
	hB := hubB.Handler()
	handlerA.Store(&hA)
	handlerB.Store(&hB)

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := hubA.StartPusher(ctx); err != nil {
			t.Errorf("hubA StartPusher: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		if err := hubB.StartPusher(ctx); err != nil {
			t.Errorf("hubB StartPusher: %v", err)
		}
	}()

	// Node A enqueues local L4 verdict -> must arrive on Node B over real HTTP.
	if !hubA.Enqueue(PeerVerdict{
		IP:              "198.51.100.77",
		CampaignID:      "cmp-alpha-01",
		RecommendedTier: "L4",
		Action:          "contain",
		MaxSeverity:     "critical",
		Depth:           4,
		WorkerCount:     3,
		Correlations:    2,
	}) {
		t.Fatal("hubA Enqueue failed")
	}

	select {
	case v := <-gotOnB:
		if v.IP != "198.51.100.77" || v.RecommendedTier != "L4" || v.OriginNodeID != "node-a" || v.CampaignID != "cmp-alpha-01" {
			t.Fatalf("unexpected verdict delivered to node-b: %+v", v)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for node-a -> node-b federation sync")
	}

	if got, ok := hubB.Lookup("198.51.100.77"); !ok || got.RecommendedTier != "L4" || got.OriginNodeID != "node-a" {
		t.Fatalf("hubB Lookup failed: ok=%v got=%+v", ok, got)
	}

	// Verify NO broadcast storm back to Node A.
	time.Sleep(80 * time.Millisecond)
	if hubA.Stats().EnvelopesRecv != 0 {
		t.Fatalf("broadcast storm detected: node-a received %d envelopes back", hubA.Stats().EnvelopesRecv)
	}

	// Node B enqueues local L3 verdict -> must arrive on Node A over real HTTP.
	if !hubB.Enqueue(PeerVerdict{
		IP:              "203.0.113.88",
		CampaignID:      "cmp-beta-02",
		RecommendedTier: "L3",
		Action:          "shadow_divert",
		MaxSeverity:     "high",
		Depth:           2,
		WorkerCount:     1,
	}) {
		t.Fatal("hubB Enqueue failed")
	}

	select {
	case v := <-gotOnA:
		if v.IP != "203.0.113.88" || v.RecommendedTier != "L3" || v.OriginNodeID != "node-b" {
			t.Fatalf("unexpected verdict delivered to node-a: %+v", v)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for node-b -> node-a federation sync")
	}

	if got, ok := hubA.Lookup("203.0.113.88"); !ok || got.RecommendedTier != "L3" || got.OriginNodeID != "node-b" {
		t.Fatalf("hubA Lookup failed: ok=%v got=%+v", ok, got)
	}

	// Wait for both senders to finish reading 200 OK before canceling pusher contexts.
	ackDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(ackDeadline) {
		if hubA.Stats().EnvelopesSent >= 1 && hubB.Stats().EnvelopesSent >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	cancel()
	wg.Wait()

	stA := hubA.Stats()
	stB := hubB.Stats()
	if stA.EnvelopesSent != 1 || stA.VerdictsSent != 1 || stA.EnvelopesRecv != 1 || stA.VerdictsIngested != 1 || stA.ActiveVerdicts != 1 {
		t.Fatalf("unexpected node-a stats: %+v", stA)
	}
	if stB.EnvelopesSent != 1 || stB.VerdictsSent != 1 || stB.EnvelopesRecv != 1 || stB.VerdictsIngested != 1 || stB.ActiveVerdicts != 1 {
		t.Fatalf("unexpected node-b stats: %+v", stB)
	}
}

func TestConcurrentRaceStress(t *testing.T) {
	key := testKey()
	hub, err := NewHub(Config{
		NodeID:    "node-race",
		SharedKey: key,
		OnPeerVerdict: func(v PeerVerdict) {
			_ = v.IP
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := hub.Handler()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		gid := g
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				ip := fmt.Sprintf("198.51.100.%d", (i%32)+1)
				body := mustMarshalEnvelope(t, Envelope{
					SchemaVersion: SchemaVersion,
					NodeID:        fmt.Sprintf("peer-%d", gid),
					SentAt:        time.Now().UTC(),
					Nonce:         fmt.Sprintf("race-nonce-%02d-%06d", gid, i),
					Verdicts: []PeerVerdict{
						{IP: ip, RecommendedTier: []string{"L1", "L2", "L3", "L4"}[i%4]},
					},
				})
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, makeSignedRequest(t, key, http.MethodPost, IngestPath, body))
				if rec.Code != http.StatusOK {
					t.Errorf("concurrent ingest status=%d", rec.Code)
				}
				_, _ = hub.Lookup(ip)
				_ = hub.ActiveCount()
				_ = hub.Stats()
				_ = hub.Enqueue(PeerVerdict{IP: ip, RecommendedTier: "L3"})
			}
		}()
	}
	wg.Wait()

	if st := hub.Stats(); st.EnvelopesRecv != 320 || st.ActiveVerdicts == 0 {
		t.Fatalf("unexpected stress stats: %+v", st)
	}
}
