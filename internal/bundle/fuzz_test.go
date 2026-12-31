package bundle

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func FuzzBundleVerify(f *testing.F) {
	fixedNow := time.Date(2026, 12, 31, 8, 30, 0, 0, time.UTC)
	key := []byte("fuzz-ouroboros-bundle-hmac-shared-key-0123456789abcdef")

	policy := []byte(`{"schema_version":"ouroboros-defense-plan-v1","token_prefix":"orb_","deny_ips":["198.51.100.7"]}`)
	scenario := []byte(`{"brand":"Ouroboros","token_prefix":"orb_"}`)

	_, validPolicyOnly, err := Sign(policy, key, SignOptions{
		Revision: 1,
		IssuedAt: fixedNow,
	})
	if err != nil {
		f.Fatalf("seed policy-only Sign: %v", err)
	}

	validFullBundle, validFullRaw, err := Sign(policy, key, SignOptions{
		Revision:      10,
		Issuer:        "ouroboros-bridge",
		ScenarioBytes: scenario,
		IssuedAt:      fixedNow,
		TTL:           time.Hour,
	})
	if err != nil {
		f.Fatalf("seed full Sign: %v", err)
	}

	tamperedB64 := *validFullBundle
	tamperedB64.PolicyB64 = tamperedB64.PolicyB64[:4] + "\n" + tamperedB64.PolicyB64[4:]
	tamperedB64Raw, _ := json.Marshal(&tamperedB64)

	_, expiredRaw, _ := Sign(policy, key, SignOptions{
		Revision: 2,
		IssuedAt: fixedNow.Add(-2 * time.Hour),
		TTL:      time.Hour,
	})

	seeds := [][]byte{
		[]byte(``),
		[]byte(`{}`),
		[]byte(`[]`),
		[]byte(`null`),
		[]byte(`{"schema_version":"ouroboros-bundle-v1","unknown":1}`),
		[]byte(`{"revision":1,"revision":2}`),
		validPolicyOnly,
		validFullRaw,
		tamperedB64Raw,
		expiredRaw,
		append(append([]byte(nil), validPolicyOnly...), []byte(" trailing")...),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 256<<10 {
			return
		}
		v, err := Verify(raw, VerifyOptions{
			Key:       key,
			Now:       fixedNow,
			ClockSkew: DefaultClockSkew,
		})
		if err != nil {
			if strings.Contains(err.Error(), string(key)) {
				t.Fatalf("error leaked key material")
			}
			if !errors.Is(err, ErrInvalidBundle) &&
				!errors.Is(err, ErrSignatureInvalid) &&
				!errors.Is(err, ErrDigestMismatch) &&
				!errors.Is(err, ErrExpired) &&
				!errors.Is(err, ErrRollback) &&
				!errors.Is(err, ErrKeyInvalid) {
				t.Fatalf("error does not wrap any sentinel error: %v", err)
			}
			return
		}

		// Invariants on any accepted bundle.
		if !utf8.Valid(raw) {
			t.Fatalf("accepted non-UTF-8 raw bundle")
		}
		if v == nil || v.Bundle == nil {
			t.Fatalf("accepted nil Verified or Bundle")
		}
		if v.Bundle.SchemaVersion != SchemaVersion {
			t.Fatalf("accepted wrong schema_version: %q", v.Bundle.SchemaVersion)
		}
		if v.Bundle.SignatureAlg != SignatureAlg {
			t.Fatalf("accepted wrong signature_alg: %q", v.Bundle.SignatureAlg)
		}
		if v.Bundle.Revision < 1 {
			t.Fatalf("accepted revision < 1: %d", v.Bundle.Revision)
		}
		if v.Bundle.KeyID != KeyID(key) {
			t.Fatalf("accepted wrong key_id: %q", v.Bundle.KeyID)
		}
		if v.Bundle.BundleID != computeBundleID(v.Bundle) {
			t.Fatalf("accepted inconsistent bundle_id: %q", v.Bundle.BundleID)
		}
		if len(v.PolicyBytes) == 0 {
			t.Fatalf("accepted empty PolicyBytes")
		}
		if len(v.RawSHA256) != sha256HexLen {
			t.Fatalf("invalid RawSHA256 length: %d", len(v.RawSHA256))
		}
	})
}
