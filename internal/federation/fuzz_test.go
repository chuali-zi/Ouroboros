package federation

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func FuzzFederationEnvelope(f *testing.F) {
	fixedNow := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	key := []byte("fuzz-federation-hmac-shared-key-0123456789abcdef")

	validEnv, _ := json.Marshal(Envelope{
		SchemaVersion: SchemaVersion,
		NodeID:        "node-remote",
		SentAt:        fixedNow,
		Nonce:         "0123456789abcdef0123456789abcdef",
		Verdicts: []PeerVerdict{
			{
				IP:              "198.51.100.10",
				CampaignID:      "cmp-fuzz-01",
				OriginNodeID:    "node-remote",
				RecommendedTier: "L4",
				Action:          "contain",
				MaxSeverity:     "critical",
				Depth:           4,
				WorkerCount:     2,
				Correlations:    1,
				ObservedAt:      fixedNow,
				ExpiresAt:       fixedNow.Add(10 * time.Minute),
			},
			{
				IP:              "::ffff:203.0.113.42",
				RecommendedTier: "L2",
			},
		},
	})
	selfLoopEnv, _ := json.Marshal(Envelope{
		SchemaVersion: SchemaVersion,
		NodeID:        "node-local",
		SentAt:        fixedNow,
		Nonce:         "self-loop-nonce-0123456789abcdef",
		Verdicts:      []PeerVerdict{{IP: "198.51.100.2", RecommendedTier: "L3"}},
	})
	extremeTimeEnv, _ := json.Marshal(Envelope{
		SchemaVersion: SchemaVersion,
		NodeID:        "node-remote",
		SentAt:        time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		Nonce:         "extreme-time-nonce-0123456789ab",
		Verdicts:      []PeerVerdict{{IP: "198.51.100.3", RecommendedTier: "L4"}},
	})

	seeds := [][]byte{
		[]byte(``),
		[]byte(`{}`),
		[]byte(`[]`),
		[]byte(`null`),
		validEnv,
		selfLoopEnv,
		extremeTimeEnv,
		[]byte(`{"schema_version":"ouroboros-fed-v1","node_id":"node-remote","sent_at":"2026-12-30T12:00:00Z","nonce":"short","verdicts":[{"ip":"198.51.100.1","recommended_tier":"L4"}]}`),
		[]byte(`{"schema_version":"ouroboros-fed-v1","node_id":"node-remote","sent_at":"2026-12-30T12:00:00Z","nonce":"0123456789abcdef","verdicts":[]}`),
		[]byte(`{"schema_version":"ouroboros-fed-v1","node_id":"node-remote","sent_at":"2026-12-30T12:00:00Z","nonce":"0123456789abcdef","extra":1,"verdicts":[{"ip":"198.51.100.1","recommended_tier":"L4"}]}`),
		{0xff, 0xfe, 0x00, '{', '}'},
	}
	for _, s := range seeds {
		f.Add(s)
	}

	hub, err := NewHub(Config{
		NodeID:    "node-local",
		SharedKey: key,
		Clock:     func() time.Time { return fixedNow },
		OnPeerVerdict: func(v PeerVerdict) {
			if v.IP == "" {
				panic("empty IP delivered to OnPeerVerdict")
			}
		},
	})
	if err != nil {
		f.Fatal(err)
	}
	handler := hub.Handler()

	f.Fuzz(func(t *testing.T, body []byte) {
		// Bound fuzz input slightly above MaxIngestBodyBytes so oversized 413 path is covered without OOM.
		if len(body) > MaxIngestBodyBytes+64 {
			body = body[:MaxIngestBodyBytes+64]
		}

		// 1. HMAC sign/verify round-trip and malformed-header resilience.
		sig := SignBody(key, body)
		if !VerifySignature(key, body, sig) {
			t.Fatalf("SignBody/VerifySignature round-trip failed for len=%d", len(body))
		}
		_ = VerifySignature(key, body, string(body))

		// 2. Signed request exercises full JSON/schema/replay/merge pipeline.
		req := httptest.NewRequest(http.MethodPost, IngestPath, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(SignatureHeader, sig)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		switch rec.Code {
		case http.StatusOK, http.StatusBadRequest, http.StatusConflict, http.StatusRequestEntityTooLarge:
		default:
			t.Fatalf("unexpected HTTP status %d for signed fuzz payload", rec.Code)
		}

		// 3. Unsigned request must reject with 401 (or 413 if oversized).
		reqBad := httptest.NewRequest(http.MethodPost, IngestPath, bytes.NewReader(body))
		reqBad.Header.Set(SignatureHeader, "sha256=deadbeef")
		recBad := httptest.NewRecorder()
		handler.ServeHTTP(recBad, reqBad)
		if len(body) > MaxIngestBodyBytes {
			if recBad.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("oversized unsigned payload got status %d, want 413", recBad.Code)
			}
		} else if recBad.Code != http.StatusUnauthorized {
			t.Fatalf("bad-signature payload got status %d, want 401", recBad.Code)
		}

		// 4. Table capacity invariant.
		if got := hub.ActiveCount(); got > PeerTableCap {
			t.Fatalf("PeerVerdictTable exceeded cap: %d > %d", got, PeerTableCap)
		}
	})
}
