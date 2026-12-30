package federation

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func BenchmarkFederationSignVerify(b *testing.B) {
	key := []byte("bench-federation-hmac-shared-key-0123456789abcdef")
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	verdicts := make([]PeerVerdict, 8)
	for i := range verdicts {
		verdicts[i] = PeerVerdict{
			IP:              fmt.Sprintf("198.51.100.%d", i+1),
			CampaignID:      fmt.Sprintf("cmp-bench-%02d", i+1),
			OriginNodeID:    "node-alpha",
			RecommendedTier: "L4",
			Action:          "contain",
			MaxSeverity:     "critical",
			Depth:           4,
			WorkerCount:     3,
			Correlations:    2,
			ObservedAt:      now,
			ExpiresAt:       now.Add(DefaultVerdictTTL),
		}
	}
	body, err := json.Marshal(Envelope{
		SchemaVersion: SchemaVersion,
		NodeID:        "node-alpha",
		SentAt:        now,
		Nonce:         "0123456789abcdef0123456789abcdef",
		Verdicts:      verdicts,
	})
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sink bool
	for i := 0; i < b.N; i++ {
		sig := SignBody(key, body)
		ok := VerifySignature(key, body, sig)
		if !ok {
			b.Fatal("VerifySignature returned false")
		}
		sink = ok
	}
	_ = sink
}

func BenchmarkFederationMerge(b *testing.B) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	hub, err := NewHub(Config{
		NodeID:    "node-bench",
		SharedKey: []byte("bench-federation-hmac-shared-key-0123456789abcdef"),
		Clock:     func() time.Time { return now },
	})
	if err != nil {
		b.Fatal(err)
	}

	const poolSize = 2048
	pool := make([]PeerVerdict, poolSize)
	for i := 0; i < poolSize; i++ {
		pool[i] = PeerVerdict{
			IP:              fmt.Sprintf("198.51.%d.%d", (i>>8)&0xff, i&0xff),
			CampaignID:      fmt.Sprintf("cmp-bench-%04d", i),
			OriginNodeID:    "node-peer",
			RecommendedTier: []string{"L2", "L3", "L4"}[i%3],
			Action:          "contain",
			MaxSeverity:     "critical",
			Depth:           3,
			WorkerCount:     2,
			Correlations:    1,
			ObservedAt:      now,
			ExpiresAt:       now.Add(DefaultVerdictTTL),
		}
	}

	// Warm up half the table so the benchmark exercises both existing updates and new inserts.
	hub.mu.Lock()
	for i := 0; i < poolSize/2; i++ {
		hub.mergeOneLocked(pool[i], now)
	}
	hub.mu.Unlock()

	b.ReportAllocs()
	b.ResetTimer()
	var sink bool
	for i := 0; i < b.N; i++ {
		v := pool[i&(poolSize-1)]
		v.ExpiresAt = now.Add(DefaultVerdictTTL + time.Duration(i&255)*time.Second)
		hub.mu.Lock()
		_, promoted := hub.mergeOneLocked(v, now)
		hub.mu.Unlock()
		sink = promoted
	}
	_ = sink
}
