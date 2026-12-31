package bundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func testKey() []byte {
	return []byte("ouroboros-bundle-test-hmac-secret-key-0123456789abcdef")
}

func testOtherKey() []byte {
	return []byte("ouroboros-bundle-other-hmac-secret-key-fedcba9876543210")
}

func testPolicy() []byte {
	return []byte(`{"schema_version":"ouroboros-defense-plan-v1","token_prefix":"orb_","deny_ips":["198.51.100.77"],"tarpit_ips":["203.0.113.10"]}`)
}

func testScenario() []byte {
	return []byte(`{"brand":"Ouroboros","token_prefix":"orb_","routes":["/api/v1/secrets"]}`)
}

func fixedTime() time.Time {
	return time.Date(2026, 12, 31, 8, 30, 0, 0, time.UTC)
}

func TestSignAndVerifyRoundTrip(t *testing.T) {
	key := testKey()
	policy := testPolicy()
	scenario := testScenario()
	now := fixedTime()

	t.Run("policy_only_no_ttl_default_issuer", func(t *testing.T) {
		b, raw, err := Sign(policy, key, SignOptions{
			Revision: 1,
			IssuedAt: now,
		})
		if err != nil {
			t.Fatalf("Sign failed: %v", err)
		}
		if b.SchemaVersion != SchemaVersion {
			t.Fatalf("SchemaVersion = %q, want %q", b.SchemaVersion, SchemaVersion)
		}
		if b.SignatureAlg != SignatureAlg {
			t.Fatalf("SignatureAlg = %q, want %q", b.SignatureAlg, SignatureAlg)
		}
		if b.Issuer != defaultIssuer {
			t.Fatalf("Issuer = %q, want %q", b.Issuer, defaultIssuer)
		}
		if b.ExpiresAt != "" {
			t.Fatalf("ExpiresAt = %q, want empty", b.ExpiresAt)
		}
		if b.ScenarioSHA256 != "" || b.ScenarioB64 != "" {
			t.Fatalf("expected empty scenario fields, got sha=%q b64=%q", b.ScenarioSHA256, b.ScenarioB64)
		}

		// Verify exact JSON field set (10 fields when optional fields omitted).
		var rawMap map[string]any
		if err := json.Unmarshal(raw, &rawMap); err != nil {
			t.Fatalf("unmarshal raw map: %v", err)
		}
		if len(rawMap) != 10 {
			t.Fatalf("expected 10 JSON fields without scenario/ttl, got %d: %v", len(rawMap), rawMap)
		}

		v, err := Verify(raw, VerifyOptions{Key: key, Now: now})
		if err != nil {
			t.Fatalf("Verify failed: %v", err)
		}
		if !bytes.Equal(v.PolicyBytes, policy) {
			t.Fatalf("PolicyBytes mismatch: got %q, want %q", v.PolicyBytes, policy)
		}
		if v.ScenarioBytes != nil {
			t.Fatalf("expected nil ScenarioBytes, got %q", v.ScenarioBytes)
		}
		if v.HasExpiry || !v.ExpiresAt.IsZero() {
			t.Fatalf("expected no expiry, got HasExpiry=%v ExpiresAt=%v", v.HasExpiry, v.ExpiresAt)
		}
		if !v.IssuedAt.Equal(now) {
			t.Fatalf("IssuedAt = %v, want %v", v.IssuedAt, now)
		}
		rawSum := sha256.Sum256(raw)
		if wantRawSHA := hex.EncodeToString(rawSum[:]); v.RawSHA256 != wantRawSHA {
			t.Fatalf("RawSHA256 = %q, want %q", v.RawSHA256, wantRawSHA)
		}
	})

	t.Run("policy_and_scenario_with_ttl_and_custom_issuer", func(t *testing.T) {
		jst := time.FixedZone("JST", 9*3600)
		issuedJST := now.In(jst).Add(500 * time.Millisecond)

		b, raw, err := Sign(policy, key, SignOptions{
			Revision:      42,
			Issuer:        "secops-control-plane 1.0",
			ScenarioBytes: scenario,
			IssuedAt:      issuedJST,
			TTL:           2 * time.Hour,
		})
		if err != nil {
			t.Fatalf("Sign failed: %v", err)
		}
		if !strings.HasSuffix(b.IssuedAt, "Z") || !strings.HasSuffix(b.ExpiresAt, "Z") {
			t.Fatalf("timestamps must be RFC3339 UTC: issued=%q expires=%q", b.IssuedAt, b.ExpiresAt)
		}

		// Verify all 13 JSON fields are present.
		var rawMap map[string]any
		if err := json.Unmarshal(raw, &rawMap); err != nil {
			t.Fatalf("unmarshal raw map: %v", err)
		}
		if len(rawMap) != 13 {
			t.Fatalf("expected 13 JSON fields with scenario+ttl, got %d: %v", len(rawMap), rawMap)
		}

		v, err := Verify(raw, VerifyOptions{
			Key:           key,
			Now:           now.Add(1 * time.Hour),
			MinRevision:   41,
			StrictGreater: true,
		})
		if err != nil {
			t.Fatalf("Verify failed: %v", err)
		}
		if !bytes.Equal(v.PolicyBytes, policy) {
			t.Fatalf("PolicyBytes mismatch")
		}
		if !bytes.Equal(v.ScenarioBytes, scenario) {
			t.Fatalf("ScenarioBytes mismatch")
		}
		if !v.HasExpiry {
			t.Fatalf("expected HasExpiry=true")
		}
		if !v.ExpiresAt.Equal(now.Add(2 * time.Hour)) {
			t.Fatalf("ExpiresAt = %v, want %v", v.ExpiresAt, now.Add(2*time.Hour))
		}
		if v.Bundle.Issuer != "secops-control-plane 1.0" {
			t.Fatalf("Issuer = %q", v.Bundle.Issuer)
		}
		if v.Bundle.Revision != 42 {
			t.Fatalf("Revision = %d, want 42", v.Bundle.Revision)
		}
	})

	t.Run("default_now_in_sign_and_verify", func(t *testing.T) {
		_, raw, err := Sign(policy, key, SignOptions{Revision: 1, TTL: time.Hour})
		if err != nil {
			t.Fatalf("Sign with default IssuedAt failed: %v", err)
		}
		v, err := Verify(raw, VerifyOptions{Key: key})
		if err != nil {
			t.Fatalf("Verify with default Now failed: %v", err)
		}
		if !v.HasExpiry {
			t.Fatalf("expected HasExpiry=true")
		}
	})
}

func TestCanonicalSigningInputExactFormat(t *testing.T) {
	b, _, err := Sign(testPolicy(), testKey(), SignOptions{
		Revision:      7,
		Issuer:        "bridge-prod",
		ScenarioBytes: testScenario(),
		IssuedAt:      fixedTime(),
		TTL:           30 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	got := string(appendCanonicalSigningInput(nil, b))
	want := "ouroboros-bundle-sig-v1\n" +
		"schema_version=" + b.SchemaVersion + "\n" +
		"bundle_id=" + b.BundleID + "\n" +
		"revision=7\n" +
		"issued_at=" + b.IssuedAt + "\n" +
		"expires_at=" + b.ExpiresAt + "\n" +
		"issuer=" + b.Issuer + "\n" +
		"policy_sha256=" + b.PolicySHA256 + "\n" +
		"scenario_sha256=" + b.ScenarioSHA256 + "\n" +
		"signature_alg=" + b.SignatureAlg + "\n" +
		"key_id=" + b.KeyID + "\n"
	if got != want {
		t.Fatalf("canonical signing string mismatch:\ngot:\n%q\nwant:\n%q", got, want)
	}
}

func TestDeterministicIDsAndZeroKeyLeakage(t *testing.T) {
	key := []byte("SUPER_SECRET_UNIQUE_TOKEN_XYZ_9876543210_DO_NOT_LEAK")
	if got := KeyID(nil); got != "" {
		t.Fatalf("KeyID(nil) = %q, want empty", got)
	}
	if got := KeyID([]byte{}); got != "" {
		t.Fatalf("KeyID(empty) = %q, want empty", got)
	}

	// Independently verify KeyID formula: "kid-" + hex(SHA256("ouroboros-bundle-key-id-v1\x00" || key))[:16]
	sum := sha256.Sum256(append([]byte("ouroboros-bundle-key-id-v1\x00"), key...))
	wantKID := "kid-" + hex.EncodeToString(sum[:])[:16]
	if got := KeyID(key); got != wantKID {
		t.Fatalf("KeyID = %q, want %q", got, wantKID)
	}

	opts := SignOptions{
		Revision:      3,
		Issuer:        "ouroboros-bridge",
		ScenarioBytes: testScenario(),
		IssuedAt:      fixedTime(),
		TTL:           time.Hour,
	}
	b1, raw1, err := Sign(testPolicy(), key, opts)
	if err != nil {
		t.Fatalf("first Sign failed: %v", err)
	}
	b2, raw2, err := Sign(testPolicy(), key, opts)
	if err != nil {
		t.Fatalf("second Sign failed: %v", err)
	}
	if b1.BundleID != b2.BundleID || !bytes.Equal(raw1, raw2) {
		t.Fatalf("Sign is not deterministic: id1=%q id2=%q", b1.BundleID, b2.BundleID)
	}
	if !strings.HasPrefix(b1.BundleID, "bndl-") || len(b1.BundleID) != 5+24 {
		t.Fatalf("unexpected BundleID format: %q", b1.BundleID)
	}

	// Changing revision changes bundle_id.
	optsRev4 := opts
	optsRev4.Revision = 4
	b3, _, err := Sign(testPolicy(), key, optsRev4)
	if err != nil {
		t.Fatalf("rev4 Sign failed: %v", err)
	}
	if b3.BundleID == b1.BundleID {
		t.Fatalf("expected different bundle_id for different revision")
	}

	// Changing key changes both key_id and bundle_id.
	b4, _, err := Sign(testPolicy(), testOtherKey(), opts)
	if err != nil {
		t.Fatalf("otherKey Sign failed: %v", err)
	}
	if b4.KeyID == b1.KeyID || b4.BundleID == b1.BundleID {
		t.Fatalf("expected different key_id and bundle_id for different key")
	}

	// Zero key leakage checks across serialized bundle, fields, and error messages.
	for _, needle := range []string{string(key), "SUPER_SECRET_UNIQUE", "DO_NOT_LEAK"} {
		if strings.Contains(string(raw1), needle) {
			t.Fatalf("serialized bundle leaked key substring %q", needle)
		}
		if strings.Contains(b1.KeyID, needle) || strings.Contains(b1.BundleID, needle) || strings.Contains(b1.SignatureHex, needle) {
			t.Fatalf("bundle metadata leaked key substring %q", needle)
		}
	}

	shortSecret := []byte("SHORT_SECRET_LEAK_CHECK")
	if _, _, err := Sign(testPolicy(), shortSecret, opts); err == nil || strings.Contains(err.Error(), "SHORT_SECRET") {
		t.Fatalf("expected ErrKeyInvalid without leaking key, got: %v", err)
	}
	if _, err := Verify(raw1, VerifyOptions{Key: shortSecret, Now: fixedTime()}); err == nil || strings.Contains(err.Error(), "SHORT_SECRET") {
		t.Fatalf("expected ErrKeyInvalid without leaking key, got: %v", err)
	}
	if _, err := Verify(raw1, VerifyOptions{Key: testOtherKey(), Now: fixedTime()}); err == nil || strings.Contains(err.Error(), string(testOtherKey()[:12])) {
		t.Fatalf("expected ErrSignatureInvalid without leaking key, got: %v", err)
	}
}

func TestSignValidationErrors(t *testing.T) {
	now := fixedTime()
	key := testKey()
	policy := testPolicy()

	// Key length boundaries: 32 and 128 valid; 31 and 129 rejected.
	if _, _, err := Sign(policy, bytes.Repeat([]byte("a"), MinKeyBytes), SignOptions{Revision: 1, IssuedAt: now}); err != nil {
		t.Fatalf("MinKeyBytes key should succeed: %v", err)
	}
	if _, _, err := Sign(policy, bytes.Repeat([]byte("b"), MaxKeyBytes), SignOptions{Revision: 1, IssuedAt: now}); err != nil {
		t.Fatalf("MaxKeyBytes key should succeed: %v", err)
	}
	for _, badLen := range []int{0, 1, MinKeyBytes - 1, MaxKeyBytes + 1} {
		_, _, err := Sign(policy, bytes.Repeat([]byte("k"), badLen), SignOptions{Revision: 1, IssuedAt: now})
		if !errors.Is(err, ErrKeyInvalid) {
			t.Fatalf("key len %d: err = %v, want ErrKeyInvalid", badLen, err)
		}
	}

	cases := []struct {
		name   string
		policy []byte
		opts   SignOptions
	}{
		{"empty_policy", nil, SignOptions{Revision: 1, IssuedAt: now}},
		{"oversized_policy", bytes.Repeat([]byte("x"), MaxBundleBytes), SignOptions{Revision: 1, IssuedAt: now}},
		{"oversized_encoded_bundle", bytes.Repeat([]byte("x"), (MaxBundleBytes*3)/4), SignOptions{Revision: 1, IssuedAt: now}},
		{"zero_revision", policy, SignOptions{Revision: 0, IssuedAt: now}},
		{"negative_ttl", policy, SignOptions{Revision: 1, IssuedAt: now, TTL: -time.Second}},
		{"subsecond_ttl", policy, SignOptions{Revision: 1, IssuedAt: now, TTL: 500 * time.Millisecond}},
		{"issuer_too_long", policy, SignOptions{Revision: 1, IssuedAt: now, Issuer: strings.Repeat("a", 129)}},
		{"issuer_newline", policy, SignOptions{Revision: 1, IssuedAt: now, Issuer: "bad\nissuer"}},
		{"issuer_cr", policy, SignOptions{Revision: 1, IssuedAt: now, Issuer: "bad\rissuer"}},
		{"issuer_nul", policy, SignOptions{Revision: 1, IssuedAt: now, Issuer: "bad\x00issuer"}},
		{"issuer_tab", policy, SignOptions{Revision: 1, IssuedAt: now, Issuer: "bad\tissuer"}},
		{"issuer_non_ascii", policy, SignOptions{Revision: 1, IssuedAt: now, Issuer: "issuer-中文"}},
		{"issuer_blank_spaces", policy, SignOptions{Revision: 1, IssuedAt: now, Issuer: "   "}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := Sign(tc.policy, key, tc.opts)
			if !errors.Is(err, ErrInvalidBundle) {
				t.Fatalf("case %s: err = %v, want ErrInvalidBundle", tc.name, err)
			}
		})
	}
}

func TestVerifySentinelErrors(t *testing.T) {
	key := testKey()
	otherKey := testOtherKey()
	now := fixedTime()
	baseBundle, baseRaw, err := Sign(testPolicy(), key, SignOptions{
		Revision:      5,
		Issuer:        "ouroboros-bridge",
		ScenarioBytes: testScenario(),
		IssuedAt:      now,
		TTL:           time.Hour,
	})
	if err != nil {
		t.Fatalf("Sign base bundle: %v", err)
	}

	mustMarshal := func(b Bundle) []byte {
		t.Helper()
		raw, err := json.Marshal(&b)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return raw
	}

	t.Run("ErrInvalidBundle_framing_and_json", func(t *testing.T) {
		unknownFieldRaw := strings.TrimSuffix(string(baseRaw), "}") + `,"unknown_field":"x"}`
		wrongCaseRaw := strings.Replace(string(baseRaw), `"revision"`, `"Revision"`, 1)
		dupFieldRaw := strings.TrimSuffix(string(baseRaw), "}") + `,"revision":5}`

		invalidInputs := []struct {
			name string
			raw  []byte
		}{
			{"empty", nil},
			{"oversized", bytes.Repeat([]byte(" "), MaxBundleBytes+1)},
			{"invalid_utf8", []byte{0xff, 0xfe, '{', '}'}},
			{"json_null", []byte("null")},
			{"json_array", []byte("[]")},
			{"json_number", []byte("123")},
			{"truncated_json", baseRaw[:len(baseRaw)-2]},
			{"unknown_field", []byte(unknownFieldRaw)},
			{"wrong_case_field", []byte(wrongCaseRaw)},
			{"duplicate_field", []byte(dupFieldRaw)},
			{"trailing_garbage", append(append([]byte(nil), baseRaw...), []byte(" garbage")...)},
			{"trailing_second_json", append(append([]byte(nil), baseRaw...), baseRaw...)},
			{"trailing_null", append(append([]byte(nil), baseRaw...), []byte(" null")...)},
			{"float_revision", []byte(strings.Replace(string(baseRaw), `"revision":5`, `"revision":5.0`, 1))},
			{"negative_revision", []byte(strings.Replace(string(baseRaw), `"revision":5`, `"revision":-1`, 1))},
			{"string_revision", []byte(strings.Replace(string(baseRaw), `"revision":5`, `"revision":"5"`, 1))},
			{"null_field_value", []byte(strings.Replace(string(baseRaw), `"issuer":"ouroboros-bridge"`, `"issuer":null`, 1))},
		}
		for _, tc := range invalidInputs {
			t.Run(tc.name, func(t *testing.T) {
				_, err := Verify(tc.raw, VerifyOptions{Key: key, Now: now})
				if !errors.Is(err, ErrInvalidBundle) {
					t.Fatalf("%s: err = %v, want ErrInvalidBundle", tc.name, err)
				}
			})
		}

		// Trailing whitespace alone is accepted.
		withTrailingNL := append(append([]byte(nil), baseRaw...), '\n')
		if _, err := Verify(withTrailingNL, VerifyOptions{Key: key, Now: now}); err != nil {
			t.Fatalf("expected trailing newline to be accepted, got %v", err)
		}
	})

	t.Run("ErrInvalidBundle_metadata_and_bundle_id", func(t *testing.T) {
		mutators := []struct {
			name   string
			mutate func(*Bundle)
		}{
			{"wrong_schema", func(b *Bundle) { b.SchemaVersion = "ouroboros-bundle-v2" }},
			{"bad_bundle_id_format", func(b *Bundle) { b.BundleID = "not-a-bndl-id" }},
			{"uppercase_bundle_id", func(b *Bundle) { b.BundleID = "bndl-" + strings.ToUpper(b.BundleID[5:]) }},
			{"zero_revision", func(b *Bundle) { b.Revision = 0 }},
			{"non_utc_issued_at", func(b *Bundle) { b.IssuedAt = "2026-12-31T08:30:00+00:00" }},
			{"bad_issued_at", func(b *Bundle) { b.IssuedAt = "not-a-time" }},
			{"zero_issued_at", func(b *Bundle) { b.IssuedAt = "0001-01-01T00:00:00Z" }},
			{"expires_equal_issued", func(b *Bundle) { b.ExpiresAt = b.IssuedAt }},
			{"expires_before_issued", func(b *Bundle) { b.ExpiresAt = now.Add(-time.Minute).Format(time.RFC3339) }},
			{"issuer_with_newline", func(b *Bundle) { b.Issuer = "a\nb" }},
			{"issuer_empty", func(b *Bundle) { b.Issuer = "" }},
			{"uppercase_policy_sha", func(b *Bundle) { b.PolicySHA256 = strings.ToUpper(b.PolicySHA256) }},
			{"missing_policy_b64", func(b *Bundle) { b.PolicyB64 = "" }},
			{"scenario_sha_without_b64", func(b *Bundle) { b.ScenarioB64 = "" }},
			{"scenario_b64_without_sha", func(b *Bundle) { b.ScenarioSHA256 = "" }},
			{"wrong_sig_alg", func(b *Bundle) { b.SignatureAlg = "RS256" }},
			{"bad_key_id_format", func(b *Bundle) { b.KeyID = "bad-key-id" }},
			{"uppercase_sig_hex", func(b *Bundle) { b.SignatureHex = strings.ToUpper(b.SignatureHex) }},
			{"short_sig_hex", func(b *Bundle) { b.SignatureHex = "deadbeef" }},
		}
		for _, tc := range mutators {
			t.Run(tc.name, func(t *testing.T) {
				cp := *baseBundle
				tc.mutate(&cp)
				_, err := Verify(mustMarshal(cp), VerifyOptions{Key: key, Now: now})
				if !errors.Is(err, ErrInvalidBundle) {
					t.Fatalf("%s: err = %v, want ErrInvalidBundle", tc.name, err)
				}
			})
		}

		// Forged inconsistent bundle_id with a valid HMAC over the forged metadata:
		// passes Step 3 (signature), MUST fail Step 4 with ErrInvalidBundle.
		forged := *baseBundle
		forged.BundleID = "bndl-000000000000000000000000"
		if forged.BundleID == baseBundle.BundleID {
			forged.BundleID = "bndl-ffffffffffffffffffffffff"
		}
		sig := computeSignature(key, &forged)
		forged.SignatureHex = hex.EncodeToString(sig[:])
		_, err := Verify(mustMarshal(forged), VerifyOptions{Key: key, Now: now})
		if !errors.Is(err, ErrInvalidBundle) {
			t.Fatalf("forged bundle_id: err = %v, want ErrInvalidBundle", err)
		}
	})

	t.Run("ErrKeyInvalid", func(t *testing.T) {
		for _, badLen := range []int{0, MinKeyBytes - 1, MaxKeyBytes + 1} {
			_, err := Verify(baseRaw, VerifyOptions{Key: bytes.Repeat([]byte("z"), badLen), Now: now})
			if !errors.Is(err, ErrKeyInvalid) {
				t.Fatalf("key len %d: err = %v, want ErrKeyInvalid", badLen, err)
			}
		}
	})

	t.Run("ErrSignatureInvalid_and_auth_before_decode", func(t *testing.T) {
		// Wrong key.
		if _, err := Verify(baseRaw, VerifyOptions{Key: otherKey, Now: now}); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("wrong key: err = %v, want ErrSignatureInvalid", err)
		}

		// Flipped signature hex character.
		badSig := *baseBundle
		if badSig.SignatureHex[0] == '0' {
			badSig.SignatureHex = "1" + badSig.SignatureHex[1:]
		} else {
			badSig.SignatureHex = "0" + badSig.SignatureHex[1:]
		}
		if _, err := Verify(mustMarshal(badSig), VerifyOptions{Key: key, Now: now}); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("flipped signature: err = %v, want ErrSignatureInvalid", err)
		}

		// Tampered metadata without re-signing.
		tamperMeta := []struct {
			name   string
			mutate func(*Bundle)
		}{
			{"issuer", func(b *Bundle) { b.Issuer = "evil-issuer" }},
			{"revision", func(b *Bundle) { b.Revision = 99 }},
			{"issued_at", func(b *Bundle) { b.IssuedAt = now.Add(-time.Second).Format(time.RFC3339) }},
			{"expires_at", func(b *Bundle) { b.ExpiresAt = now.Add(2 * time.Hour).Format(time.RFC3339) }},
			{"policy_sha256", func(b *Bundle) { b.PolicySHA256 = strings.Repeat("a", 64) }},
			{"bundle_id", func(b *Bundle) { b.BundleID = "bndl-" + strings.Repeat("f", 24) }},
			{"key_id_valid_hmac_mismatch", func(b *Bundle) {
				b.KeyID = KeyID(otherKey)
				sig := computeSignature(key, b)
				b.SignatureHex = hex.EncodeToString(sig[:])
			}},
		}
		for _, tc := range tamperMeta {
			t.Run(tc.name, func(t *testing.T) {
				cp := *baseBundle
				tc.mutate(&cp)
				_, err := Verify(mustMarshal(cp), VerifyOptions{Key: key, Now: now})
				if !errors.Is(err, ErrSignatureInvalid) {
					t.Fatalf("tamper %s: err = %v, want ErrSignatureInvalid", tc.name, err)
				}
			})
		}

		// Authenticate-before-decode invariant: invalid signature AND whitespace-corrupted base64
		// MUST fail at Step 3 (ErrSignatureInvalid), NOT Step 5 (ErrDigestMismatch).
		authFirst := *baseBundle
		authFirst.PolicyB64 = "not valid\nbase64!!"
		if _, err := Verify(mustMarshal(authFirst), VerifyOptions{Key: otherKey, Now: now}); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("auth-before-decode failed: err = %v, want ErrSignatureInvalid", err)
		}
	})

	t.Run("ErrDigestMismatch_tamper_and_base64_whitespace", func(t *testing.T) {
		tamperPayloads := []struct {
			name   string
			mutate func(*Bundle)
		}{
			{"tampered_policy_b64", func(b *Bundle) {
				b.PolicyB64 = base64.StdEncoding.EncodeToString([]byte(`{"tampered":true}`))
			}},
			{"tampered_scenario_b64", func(b *Bundle) {
				b.ScenarioB64 = base64.StdEncoding.EncodeToString([]byte(`{"tampered":true}`))
			}},
			{"policy_b64_lf_whitespace", func(b *Bundle) {
				b.PolicyB64 = b.PolicyB64[:4] + "\n" + b.PolicyB64[4:]
			}},
			{"policy_b64_crlf_whitespace", func(b *Bundle) {
				b.PolicyB64 = b.PolicyB64[:4] + "\r\n" + b.PolicyB64[4:]
			}},
			{"policy_b64_space", func(b *Bundle) {
				b.PolicyB64 = " " + b.PolicyB64
			}},
			{"policy_b64_tab", func(b *Bundle) {
				b.PolicyB64 = b.PolicyB64 + "\t"
			}},
			{"policy_b64_4byte_with_newline", func(b *Bundle) {
				// Length is a multiple of 4, contains '\n' which stdlib DecodeString would ignore.
				b.PolicyB64 = "YW\n\nj" + "aaa"
			}},
			{"scenario_b64_lf_whitespace", func(b *Bundle) {
				b.ScenarioB64 = b.ScenarioB64 + "\n"
			}},
			{"policy_b64_noncanonical_padding", func(b *Bundle) {
				// "YWJ=" has non-zero padding bits; Strict() rejects it.
				b.PolicyB64 = "YWJ="
			}},
		}
		for _, tc := range tamperPayloads {
			t.Run(tc.name, func(t *testing.T) {
				cp := *baseBundle
				tc.mutate(&cp)
				_, err := Verify(mustMarshal(cp), VerifyOptions{Key: key, Now: now})
				if !errors.Is(err, ErrDigestMismatch) {
					t.Fatalf("%s: err = %v, want ErrDigestMismatch", tc.name, err)
				}
			})
		}
	})

	t.Run("ErrExpired_expiry_future_and_clock_skew", func(t *testing.T) {
		expiresAt := now.Add(time.Hour)

		// Exactly at expires_at + DefaultClockSkew -> valid.
		if _, err := Verify(baseRaw, VerifyOptions{Key: key, Now: expiresAt.Add(DefaultClockSkew)}); err != nil {
			t.Fatalf("at exact expiry+skew boundary should pass: %v", err)
		}
		// 1 second past expires_at + DefaultClockSkew -> ErrExpired.
		if _, err := Verify(baseRaw, VerifyOptions{Key: key, Now: expiresAt.Add(DefaultClockSkew + time.Second)}); !errors.Is(err, ErrExpired) {
			t.Fatalf("past expiry+skew: err = %v, want ErrExpired", err)
		}

		// Issued in the future: exactly at issued_at - DefaultClockSkew -> valid.
		if _, err := Verify(baseRaw, VerifyOptions{Key: key, Now: now.Add(-DefaultClockSkew)}); err != nil {
			t.Fatalf("at exact future-skew boundary should pass: %v", err)
		}
		// 1 second earlier than issued_at - DefaultClockSkew -> ErrExpired.
		if _, err := Verify(baseRaw, VerifyOptions{Key: key, Now: now.Add(-DefaultClockSkew - time.Second)}); !errors.Is(err, ErrExpired) {
			t.Fatalf("future issued_at beyond skew: err = %v, want ErrExpired", err)
		}

		// Custom ClockSkew > MaxClockSkew is clamped to MaxClockSkew (5m).
		if _, err := Verify(baseRaw, VerifyOptions{Key: key, Now: expiresAt.Add(MaxClockSkew), ClockSkew: time.Hour}); err != nil {
			t.Fatalf("at MaxClockSkew boundary should pass: %v", err)
		}
		if _, err := Verify(baseRaw, VerifyOptions{Key: key, Now: expiresAt.Add(MaxClockSkew + time.Second), ClockSkew: time.Hour}); !errors.Is(err, ErrExpired) {
			t.Fatalf("beyond MaxClockSkew even with ClockSkew=1h: err = %v, want ErrExpired", err)
		}
	})

	t.Run("ErrRollback_strict_and_non_strict", func(t *testing.T) {
		// baseBundle has Revision == 5.
		// StrictGreater: true
		if _, err := Verify(baseRaw, VerifyOptions{Key: key, Now: now, MinRevision: 0, StrictGreater: true}); err != nil {
			t.Fatalf("StrictGreater MinRevision=0 rev=5 should pass: %v", err)
		}
		if _, err := Verify(baseRaw, VerifyOptions{Key: key, Now: now, MinRevision: 4, StrictGreater: true}); err != nil {
			t.Fatalf("StrictGreater MinRevision=4 rev=5 should pass: %v", err)
		}
		if _, err := Verify(baseRaw, VerifyOptions{Key: key, Now: now, MinRevision: 5, StrictGreater: true}); !errors.Is(err, ErrRollback) {
			t.Fatalf("StrictGreater MinRevision=5 rev=5: err = %v, want ErrRollback", err)
		}
		if _, err := Verify(baseRaw, VerifyOptions{Key: key, Now: now, MinRevision: 6, StrictGreater: true}); !errors.Is(err, ErrRollback) {
			t.Fatalf("StrictGreater MinRevision=6 rev=5: err = %v, want ErrRollback", err)
		}

		// StrictGreater: false
		if _, err := Verify(baseRaw, VerifyOptions{Key: key, Now: now, MinRevision: 0, StrictGreater: false}); err != nil {
			t.Fatalf("non-strict MinRevision=0 rev=5 should pass: %v", err)
		}
		if _, err := Verify(baseRaw, VerifyOptions{Key: key, Now: now, MinRevision: 5, StrictGreater: false}); err != nil {
			t.Fatalf("non-strict MinRevision=5 rev=5 should pass: %v", err)
		}
		if _, err := Verify(baseRaw, VerifyOptions{Key: key, Now: now, MinRevision: 6, StrictGreater: false}); !errors.Is(err, ErrRollback) {
			t.Fatalf("non-strict MinRevision=6 rev=5: err = %v, want ErrRollback", err)
		}
	})
}

func TestLoadKeyFile(t *testing.T) {
	dir := t.TempDir()
	secret := testKey()

	t.Run("valid_0600_and_newline_trimming", func(t *testing.T) {
		variants := []struct {
			name    string
			content []byte
			perm    os.FileMode
		}{
			{"raw_0600", secret, 0600},
			{"trailing_lf_0600", append(append([]byte(nil), secret...), '\n'), 0600},
			{"trailing_crlf_0600", append(append([]byte(nil), secret...), '\r', '\n'), 0600},
			{"leading_and_trailing_lf_0400", append([]byte{'\n'}, append(append([]byte(nil), secret...), '\n')...), 0400},
		}
		for _, tc := range variants {
			p := filepath.Join(dir, tc.name+".key")
			if err := os.WriteFile(p, tc.content, 0600); err != nil {
				t.Fatalf("write %s: %v", tc.name, err)
			}
			if runtime.GOOS != "windows" {
				if err := os.Chmod(p, tc.perm); err != nil {
					t.Fatalf("chmod %s: %v", tc.name, err)
				}
			}
			got, err := LoadKeyFile(p)
			if err != nil {
				t.Fatalf("LoadKeyFile(%s) failed: %v", tc.name, err)
			}
			if !bytes.Equal(got, secret) {
				t.Fatalf("LoadKeyFile(%s) mismatch: got len %d, want len %d", tc.name, len(got), len(secret))
			}
		}
	})

	t.Run("reject_wide_permissions", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX permission bits not enforced on Windows")
		}
		for _, mode := range []os.FileMode{0644, 0640, 0604, 0700} {
			p := filepath.Join(dir, fmt.Sprintf("perm-%04o.key", mode))
			if err := os.WriteFile(p, secret, 0600); err != nil {
				t.Fatalf("write: %v", err)
			}
			if err := os.Chmod(p, mode); err != nil {
				t.Fatalf("chmod: %v", err)
			}
			if _, err := LoadKeyFile(p); !errors.Is(err, ErrKeyInvalid) {
				t.Fatalf("mode %04o: err = %v, want ErrKeyInvalid", mode, err)
			}
		}
	})

	t.Run("reject_symlink_dir_missing_and_bad_lengths", func(t *testing.T) {
		realPath := filepath.Join(dir, "real.key")
		if err := os.WriteFile(realPath, secret, 0600); err != nil {
			t.Fatalf("write real: %v", err)
		}
		linkPath := filepath.Join(dir, "link.key")
		if err := os.Symlink(realPath, linkPath); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if _, err := LoadKeyFile(linkPath); !errors.Is(err, ErrKeyInvalid) {
			t.Fatalf("symlink: err = %v, want ErrKeyInvalid", err)
		}
		if _, err := LoadKeyFile(dir); !errors.Is(err, ErrKeyInvalid) {
			t.Fatalf("directory: err = %v, want ErrKeyInvalid", err)
		}
		if _, err := LoadKeyFile(""); !errors.Is(err, ErrKeyInvalid) {
			t.Fatalf("empty path: err = %v, want ErrKeyInvalid", err)
		}

		missingErrPath := filepath.Join(dir, "does-not-exist.key")
		_, err := LoadKeyFile(missingErrPath)
		if !errors.Is(err, ErrKeyInvalid) || !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("missing file: err = %v, want ErrKeyInvalid and os.ErrNotExist", err)
		}

		for _, badLen := range []int{0, MinKeyBytes - 1, MaxKeyBytes + 1, 512} {
			p := filepath.Join(dir, fmt.Sprintf("len-%d.key", badLen))
			if err := os.WriteFile(p, bytes.Repeat([]byte("x"), badLen), 0600); err != nil {
				t.Fatalf("write len %d: %v", badLen, err)
			}
			if _, err := LoadKeyFile(p); !errors.Is(err, ErrKeyInvalid) {
				t.Fatalf("len %d: err = %v, want ErrKeyInvalid", badLen, err)
			}
		}
	})
}

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	_, raw, err := Sign(testPolicy(), testKey(), SignOptions{Revision: 1, IssuedAt: fixedTime()})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	regularPath := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(regularPath, raw, 0644); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	got, err := ReadFile(regularPath)
	if err != nil {
		t.Fatalf("ReadFile regular failed: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("ReadFile content mismatch")
	}

	// Reject symlink.
	linkPath := filepath.Join(dir, "bundle-link.json")
	if err := os.Symlink(regularPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := ReadFile(linkPath); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("ReadFile symlink: err = %v, want ErrInvalidBundle", err)
	}

	// Reject directory and empty path.
	if _, err := ReadFile(dir); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("ReadFile dir: err = %v, want ErrInvalidBundle", err)
	}
	if _, err := ReadFile(""); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("ReadFile empty: err = %v, want ErrInvalidBundle", err)
	}

	// Reject oversized file (> MaxBundleBytes).
	bigPath := filepath.Join(dir, "oversized.json")
	f, err := os.Create(bigPath)
	if err != nil {
		t.Fatalf("create oversized: %v", err)
	}
	if err := f.Truncate(MaxBundleBytes + 1); err != nil {
		_ = f.Close()
		t.Fatalf("truncate oversized: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close oversized: %v", err)
	}
	if _, err := ReadFile(bigPath); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("ReadFile oversized: err = %v, want ErrInvalidBundle", err)
	}
	if _, err := ReadFile(filepath.Join(dir, "missing.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadFile missing: err = %v, want os.ErrNotExist", err)
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	_, raw1, err := Sign(testPolicy(), testKey(), SignOptions{Revision: 1, IssuedAt: fixedTime()})
	if err != nil {
		t.Fatalf("Sign rev1: %v", err)
	}
	_, raw2, err := Sign(testPolicy(), testKey(), SignOptions{Revision: 2, IssuedAt: fixedTime()})
	if err != nil {
		t.Fatalf("Sign rev2: %v", err)
	}

	outPath := filepath.Join(dir, "policy-bundle.json")
	if err := WriteFileAtomic(outPath, raw1, 0600); err != nil {
		t.Fatalf("WriteFileAtomic initial failed: %v", err)
	}
	got, err := ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile after WriteFileAtomic: %v", err)
	}
	if !bytes.Equal(got, raw1) {
		t.Fatalf("initial written content mismatch")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Lstat(outPath)
		if err != nil {
			t.Fatalf("Lstat: %v", err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("perm = %04o, want 0600", info.Mode().Perm())
		}
	}

	// Overwrite existing regular file atomically (perm 0 defaults to 0644).
	if err := WriteFileAtomic(outPath, raw2, 0); err != nil {
		t.Fatalf("WriteFileAtomic overwrite failed: %v", err)
	}
	got2, err := ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile after overwrite: %v", err)
	}
	if !bytes.Equal(got2, raw2) {
		t.Fatalf("overwritten content mismatch")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Lstat(outPath)
		if err != nil {
			t.Fatalf("Lstat after overwrite: %v", err)
		}
		if info.Mode().Perm() != 0644 {
			t.Fatalf("default perm = %04o, want 0644", info.Mode().Perm())
		}
	}

	// Refuse to overwrite existing symlink and leave target untouched.
	victimPath := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victimPath, []byte("untouched"), 0644); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	linkPath := filepath.Join(dir, "out-link.json")
	if err := os.Symlink(victimPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := WriteFileAtomic(linkPath, raw1, 0644); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("WriteFileAtomic symlink: err = %v, want ErrInvalidBundle", err)
	}
	victimData, err := os.ReadFile(victimPath)
	if err != nil || string(victimData) != "untouched" {
		t.Fatalf("symlink target was modified: data=%q err=%v", victimData, err)
	}

	// Refuse to overwrite directory, empty path, oversized data, or missing parent dir.
	if err := WriteFileAtomic(dir, raw1, 0644); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("WriteFileAtomic dir: err = %v, want ErrInvalidBundle", err)
	}
	if err := WriteFileAtomic("", raw1, 0644); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("WriteFileAtomic empty path: err = %v, want ErrInvalidBundle", err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "too-big.json"), make([]byte, MaxBundleBytes+1), 0644); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("WriteFileAtomic oversized: err = %v, want ErrInvalidBundle", err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "no-such-dir", "bundle.json"), raw1, 0644); err == nil {
		t.Fatalf("WriteFileAtomic missing parent dir should fail")
	}

	// Confirm no leftover temporary files remain in dir.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".ouroboros-bundle-") {
			t.Fatalf("leftover temp file found: %s", entry.Name())
		}
	}
}
