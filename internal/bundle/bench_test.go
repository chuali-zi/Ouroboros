package bundle

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func BenchmarkBundleSignVerify(b *testing.B) {
	key := []byte("bench-ouroboros-bundle-hmac-shared-key-0123456789abcdef")
	now := time.Date(2026, 12, 31, 8, 30, 0, 0, time.UTC)

	var denyIPs []string
	for i := 1; i <= 32; i++ {
		denyIPs = append(denyIPs, fmt.Sprintf(`"198.51.100.%d"`, i))
	}
	policy := []byte(`{"schema_version":"ouroboros-defense-plan-v1","token_prefix":"orb_","deny_ips":[` +
		strings.Join(denyIPs, ",") +
		`],"tarpit_ips":["203.0.113.10","203.0.113.11"],"honeypot_paths":["/admin/export","/internal/credentials"]}`)
	scenario := []byte(`{"brand":"Ouroboros","token_prefix":"orb_","routes":["/api/v1/secrets","/api/v1/tokens","/admin/audit"]}`)

	b.ReportAllocs()
	b.ResetTimer()
	var sink uint64
	for i := 0; i < b.N; i++ {
		rev := uint64(i + 1)
		_, raw, err := Sign(policy, key, SignOptions{
			Revision:      rev,
			Issuer:        "ouroboros-bridge",
			ScenarioBytes: scenario,
			IssuedAt:      now,
			TTL:           24 * time.Hour,
		})
		if err != nil {
			b.Fatal(err)
		}
		v, err := Verify(raw, VerifyOptions{
			Key:           key,
			Now:           now,
			ClockSkew:     DefaultClockSkew,
			MinRevision:   rev - 1,
			StrictGreater: true,
		})
		if err != nil {
			b.Fatal(err)
		}
		sink += v.Bundle.Revision
	}
	_ = sink
}
