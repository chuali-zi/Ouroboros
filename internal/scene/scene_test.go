package scene

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/config"
)

func TestCompileDefaultAndValidation(t *testing.T) {
	w, err := Compile(config.Default)
	if err != nil {
		t.Fatalf("Compile(config.Default): %v", err)
	}
	if w.Version() != "helios-v1" || w.Product() != "Helios Cloud Ops" || w.TokenPrefix() != "hlk" || w.DeepLoopDepth() != 4 {
		t.Fatalf("unexpected compiled profile: version=%q product=%q prefix=%q deep=%d", w.Version(), w.Product(), w.TokenPrefix(), w.DeepLoopDepth())
	}
	if len(w.Regions()) != 3 || len(w.Tiers()) != 5 || len(w.Services()) != 4 || len(w.LureAccounts()) != 2 {
		t.Fatalf("unexpected collection sizes")
	}

	// Reject oversized config.
	if _, err := Compile(bytes.Repeat([]byte(" "), MaxConfigBytes+1)); err == nil {
		t.Fatal("accepted oversized config")
	}
	// Reject invalid seed, prefix, deep_loop_depth, and unknown field.
	for _, bad := range [][]byte{
		bytes.Replace(config.Default, []byte(`"seed": 31337`), []byte(`"seed": 0`), 1),
		bytes.Replace(config.Default, []byte(`"token_prefix": "hlk"`), []byte(`"token_prefix": "BAD_PREFIX"`), 1),
		bytes.Replace(config.Default, []byte(`"deep_loop_depth": 4`), []byte(`"deep_loop_depth": 1`), 1),
		bytes.Replace(config.Default, []byte(`"port": 8443`), []byte(`"port": 70000`), 1),
		[]byte(`{"unknown_field": 1}`),
	} {
		if _, err := Compile(bad); err == nil {
			t.Errorf("expected compile error for %s", string(bad[:min(len(bad), 80)]))
		}
	}
}

func TestHoneyTokenCodecAndTamperRejection(t *testing.T) {
	key := DeriveSigningKey(31337, []byte("fixed-test-secret-0123456789abcdef"))
	cid := "a1b2c3d4e5f6"

	tok, tid, err := EncodeToken("hlk", key, ChannelEnv, 1, cid, 7)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}
	if len(tok) != 36 || !strings.HasPrefix(tok, "hlk_") {
		t.Fatalf("unexpected wire format: %q (len=%d)", tok, len(tok))
	}
	if tid != "ht-a1b2c3d4-0007" {
		t.Fatalf("unexpected token ID: %q", tid)
	}

	// Verify exact binary layout before base64url.
	raw, err := base64.RawURLEncoding.DecodeString(tok[4:])
	if err != nil || len(raw) != 24 {
		t.Fatalf("decoded length=%d err=%v", len(raw), err)
	}
	if raw[0] != TokenVersion || raw[1] != ChannelEnv || raw[2] != 0 || raw[3] != 1 {
		t.Fatalf("unexpected header bytes: %x", raw[:4])
	}

	claims, ok := VerifyToken("hlk", key, tok)
	if !ok {
		t.Fatal("VerifyToken failed on valid token")
	}
	if claims.CampaignID != cid || claims.Channel != ChannelEnv || claims.Depth != 1 || claims.TokenSeq != 7 || claims.TokenID != tid {
		t.Fatalf("claims mismatch: %+v", claims)
	}

	// Tamper every single bit of the 24-byte payload -> must fail verification.
	for bit := 0; bit < 24*8; bit++ {
		mut := append([]byte(nil), raw...)
		mut[bit/8] ^= 1 << (bit % 8)
		badTok := "hlk_" + base64.RawURLEncoding.EncodeToString(mut)
		if _, ok := VerifyToken("hlk", key, badTok); ok {
			t.Fatalf("tampered bit %d was accepted", bit)
		}
	}

	// Wrong signing key or wrong prefix must fail.
	otherKey := DeriveSigningKey(31337, []byte("different-secret"))
	if _, ok := VerifyToken("hlk", otherKey, tok); ok {
		t.Fatal("accepted token under different signing key")
	}
	if _, ok := VerifyToken("xyz", key, tok); ok {
		t.Fatal("accepted token under different prefix")
	}
}

func TestDeterministicShardAndRollover(t *testing.T) {
	w, err := Compile(config.Default)
	if err != nil {
		t.Fatal(err)
	}
	cid := "0123456789ab"
	s1 := w.Shard(cid, 1, 64)
	s1Again := w.Shard(cid, 1, 64)
	if s1.Service.ID != s1Again.Service.ID || s1.Secret.ID != s1Again.Secret.ID {
		t.Fatal("shard derivation is not deterministic")
	}
	if !strings.HasPrefix(s1.Service.ID, "svc-vault-core-d1-") {
		t.Fatalf("unexpected depth-1 service ID: %q", s1.Service.ID)
	}
	if _, ok := w.LookupService(cid, s1.Service.ID, 1, 64); !ok {
		t.Fatal("LookupService failed for valid depth-1 service")
	}
	if _, ok := w.LookupSecret(cid, s1.Secret.ID, 1, 64); !ok {
		t.Fatal("LookupSecret failed for valid depth-1 secret")
	}
	if _, ok := w.LookupBackup(cid, s1.Backup.ID, 1, 64); !ok {
		t.Fatal("LookupBackup failed for valid depth-1 backup")
	}
	if _, ok := w.LookupDeployment(cid, s1.Deployment.ID, 1, 64); !ok {
		t.Fatal("LookupDeployment failed for valid depth-1 deployment")
	}
	if _, ok := w.LookupNode(cid, s1.Node.ID, 1, 64); !ok {
		t.Fatal("LookupNode failed for valid depth-1 node")
	}

	// Cyclic rollover when depth >= maxDepth.
	rolled := w.Shard(cid, 4, 4)
	if rolled.EffectiveTier != 1 || rolled.Cycle != 1 || rolled.Tier != "vault-core" {
		t.Fatalf("unexpected rollover shard: eff=%d cycle=%d tier=%q", rolled.EffectiveTier, rolled.Cycle, rolled.Tier)
	}
	if !strings.HasPrefix(rolled.Service.ID, "svc-vault-core-d4-") {
		t.Fatalf("unexpected rolled service ID: %q", rolled.Service.ID)
	}
	if _, ok := w.LookupService(cid, rolled.Service.ID, 4, 4); !ok {
		t.Fatal("LookupService failed on rolled depth")
	}
	if _, ok := w.LookupService(cid, "svc-nonexistent", 4, 4); ok {
		t.Fatal("LookupService accepted invalid ID")
	}
}
