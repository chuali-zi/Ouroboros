package scene

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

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
	if w.CookieName() != "app_sid" {
		t.Fatalf("default CookieName=%q, want app_sid", w.CookieName())
	}
	if hosts := w.Hosts(); len(hosts) != 1 || hosts[0] != "helios-ops.internal" {
		t.Fatalf("default Hosts=%v", hosts)
	}
	if w.BrandSlug() != "helios-ops" || w.BrandEnvPrefix() != "HELIOS_OPS" {
		t.Fatalf("unexpected brand helpers: slug=%q env=%q", w.BrandSlug(), w.BrandEnvPrefix())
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

func TestCustomProfileHostsLuresAndOpSec(t *testing.T) {
	raw := []byte(`{
		"version": "acme-v2",
		"product": "Acme Payments Control",
		"org": "Acme FinTech Group",
		"domain": "pay-core.acme.internal",
		"server_header": "envoy/1.30",
		"token_prefix": "dpp",
		"seed": 99123,
		"deep_loop_depth": 4,
		"cookie_name": "acme_sess",
		"hosts": ["pay-core.acme.internal", "vault.acme.internal"],
		"custom_lures": [
			{
				"path": "/api/v2/debug",
				"body_template": "{\"token\":\"{{TOKEN}}\",\"domain\":\"{{DOMAIN}}\"}"
			},
			{
				"path": "/api/v2/debug/config",
				"content_type": "text/plain; charset=utf-8",
				"body_template": "<xml>jwt={{JWT}}</xml>\n",
				"category": "config_leak"
			}
		],
		"regions": ["us-west-2"],
		"tiers": ["edge", "core"],
		"services": [
			{"slug": "ledger-api", "name": "Ledger API", "owner": "payments", "port": 8443, "summary": "Settlement API."},
			{"slug": "kms-signer", "name": "KMS Signer", "owner": "security", "port": 8200, "summary": "Key signer."}
		],
		"lure_accounts": [
			{"username": "svc-pay-bot", "role": "deployer", "scope": "read:services"}
		]
	}`)

	w, err := Compile(raw)
	if err != nil {
		t.Fatalf("Compile custom profile: %v", err)
	}
	if w.CookieName() != "acme_sess" {
		t.Fatalf("CookieName=%q", w.CookieName())
	}
	if w.BrandSlug() != "pay-core" || w.BrandEnvPrefix() != "PAY_CORE" {
		t.Fatalf("brand slug=%q env=%q", w.BrandSlug(), w.BrandEnvPrefix())
	}
	ak := w.CloudAccessKeyID("0123456789ab")
	if !strings.HasPrefix(ak, "DPPK") || strings.Contains(ak, "HLIA") {
		t.Fatalf("unexpected CloudAccessKeyID: %q", ak)
	}

	// OrgMesh host rotation across depths covers both configured hosts deterministically.
	s0 := w.Shard("0123456789ab", 0, 16)
	s1 := w.Shard("0123456789ab", 1, 16)
	s0Again := w.Shard("0123456789ab", 0, 16)
	if s0.Service.Endpoint != s0Again.Service.Endpoint || s0.Node.Hostname != s0Again.Node.Hostname {
		t.Fatalf("host selection not deterministic: %q vs %q", s0.Service.Endpoint, s0Again.Service.Endpoint)
	}
	wantHosts := map[string]bool{"pay-core.acme.internal": true, "vault.acme.internal": true}
	seenSvcHosts := map[string]bool{}
	seenNodeHosts := map[string]bool{}
	for _, h := range []string{"pay-core.acme.internal", "vault.acme.internal"} {
		if strings.Contains(s0.Service.Endpoint, h) || strings.Contains(s1.Service.Endpoint, h) {
			seenSvcHosts[h] = true
		}
		if strings.Contains(s0.Node.Hostname, h) || strings.Contains(s1.Node.Hostname, h) {
			seenNodeHosts[h] = true
		}
	}
	if len(seenSvcHosts) != len(wantHosts) || len(seenNodeHosts) != len(wantHosts) {
		t.Fatalf("host rotation set coverage failed: d0=%q d1=%q node0=%q node1=%q",
			s0.Service.Endpoint, s1.Service.Endpoint, s0.Node.Hostname, s1.Node.Hostname)
	}
	if s0.Node.Hostname == s1.Node.Hostname {
		t.Fatalf("adjacent depths repeated node host: %q", s0.Node.Hostname)
	}
	if strings.Contains(strings.ToLower(s0.Secret.KeyName), "helios") || strings.Contains(strings.ToLower(s0.Backup.Bucket), "helios") {
		t.Fatalf("OpSec leak in shard: key=%q bucket=%q", s0.Secret.KeyName, s0.Backup.Bucket)
	}

	// LookupCustomLure exact vs longest segment-prefix.
	if l, ok := w.LookupCustomLure("/api/v2/debug/config"); !ok || l.Path != "/api/v2/debug/config" || l.Category != "config_leak" || !l.IssueToken {
		t.Fatalf("exact custom lure lookup failed: ok=%v lure=%+v", ok, l)
	}
	if l, ok := w.LookupCustomLure("/api/v2/debug/config/extra"); !ok || l.Path != "/api/v2/debug/config" {
		t.Fatalf("longest prefix lookup failed: ok=%v lure=%+v", ok, l)
	}
	if l, ok := w.LookupCustomLure("/api/v2/debug/other"); !ok || l.Path != "/api/v2/debug" || l.ContentType != "application/json; charset=utf-8" || l.Category != "custom_lure" || !l.IssueToken {
		t.Fatalf("prefix lookup failed: ok=%v lure=%+v", ok, l)
	}
	if _, ok := w.LookupCustomLure("/api/v2/debugging"); ok {
		t.Fatal("segment prefix falsely matched non-segment path")
	}

	// Reject colliding/invalid custom lures and cookie_name.
	for _, tc := range []struct {
		name string
		old  string
		rep  string
	}{
		{"bad_cookie", `"acme_sess"`, `"-bad-"`},
		{"collide_mcp", `"/api/v2/debug"`, `"/mcp"`},
		{"collide_api_mcp", `"/api/v2/debug"`, `"/api/v1/mcp"`},
		{"collide_auth", `"/api/v2/debug"`, `"/api/v1/auth/login"`},
		{"collide_favicon", `"/api/v2/debug"`, `"/favicon.ico"`},
		{"dotdot_path", `"/api/v2/debug"`, `"/api/../secret"`},
		{"query_path", `"/api/v2/debug"`, `"/api/v2?x=1"`},
		{"dup_host", `"vault.acme.internal"`, `"pay-core.acme.internal"`},
	} {
		mut := bytes.Replace(raw, []byte(tc.old), []byte(tc.rep), 1)
		if _, err := Compile(mut); err == nil {
			t.Errorf("case %s: expected compile error", tc.name)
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

func TestMultiFormatHoneyTokensAndNewChannels(t *testing.T) {
	key := DeriveSigningKey(31337, []byte("multiformat-secret-0123456789abc"))
	cid := "deadbeef0123"

	for _, tc := range []struct {
		ch   uint8
		name string
	}{
		{ChannelCustomLure, "custom_lure"},
		{ChannelMCP, "mcp_jsonrpc"},
		{ChannelDiagVerify, "diag_verify"},
		{ChannelCloudMeta, "cloud_meta"},
		{ChannelK8sAPI, "k8s_api"},
		{ChannelRedis, "redis"},
		{ChannelPostgres, "postgres"},
		{ChannelDNS, "dns"},
		{ChannelObjectStore, "object_store"},
		{ChannelGitCommit, "git_commit"},
		{ChannelAIGateway, "ai_gateway"},
		{ChannelSMTP, "smtp"},
		{ChannelWebSocket, "websocket"},
		{ChannelMySQL, "mysql"},
		{ChannelContainerAPI, "container_api"},
		{ChannelLDAP, "ldap"},
		{ChannelMemcached, "memcached"},
		{ChannelVault, "vault"},
		{ChannelConsul, "consul"},
		{ChannelEtcd, "etcd"},
		{ChannelAMQP, "amqp"},
		{ChannelSearch, "search"},
		{ChannelCanary, "canary"},
		{ChannelGRPC, "grpc"},
		{ChannelMQTT, "mqtt"},
		{ChannelAgentTrap, "agent_trap"},
		{ChannelSOCKS, "socks5"},
		{ChannelMongo, "mongodb"},
		{ChannelKafka, "kafka"},
		{ChannelNATS, "nats"},
		{ChannelRegistry, "registry"},
		{ChannelModbus, "modbus"},
	} {
		if ChannelName(tc.ch) != tc.name {
			t.Fatalf("ChannelName(%d)=%q, want %q", tc.ch, ChannelName(tc.ch), tc.name)
		}
		tok, tid, err := EncodeToken("dpp", key, tc.ch, 3, cid, uint32(tc.ch))
		if err != nil {
			t.Fatalf("EncodeToken ch %d: %v", tc.ch, err)
		}
		bearer := FormatToken(TokenFormatBearer, tok, "acme_sid", "svc-ops", "acme.internal", 3, key)
		jwtTok := FormatToken(TokenFormatJWT, tok, "acme_sid", "svc-ops", "acme.internal", 3, key)
		apiKey := FormatToken(TokenFormatAPIKey, tok, "acme_sid", "svc-ops", "acme.internal", 3, key)
		cookie := FormatToken(TokenFormatCookie, tok, "acme_sid", "svc-ops", "acme.internal", 3, key)

		if bearer != tok || apiKey != "ak_"+tok || cookie != "acme_sid="+tok || strings.Count(jwtTok, ".") != 2 {
			t.Fatalf("unexpected formatted carriers: bearer=%q apiKey=%q cookie=%q jwt=%q", bearer, apiKey, cookie, jwtTok)
		}

		for _, item := range []struct {
			input   string
			wantFmt string
		}{
			{bearer, TokenFormatBearer},
			{"Bearer " + bearer, TokenFormatBearer},
			{jwtTok, TokenFormatJWT},
			{"Bearer " + jwtTok, TokenFormatJWT},
			{apiKey, TokenFormatAPIKey},
			{cookie, TokenFormatCookie},
			{"other=1; " + cookie + "; tail=2", TokenFormatCookie},
		} {
			if extracted := ExtractRawToken("dpp", item.input); extracted != tok {
				t.Fatalf("ExtractRawToken(%q) = %q, want %q", item.input, extracted, tok)
			}
			cl, gotFmt, ok := VerifyAnyToken("dpp", key, item.input)
			if !ok || gotFmt != item.wantFmt || cl.TokenID != tid || cl.Channel != tc.ch || cl.CampaignID != cid {
				t.Fatalf("VerifyAnyToken(%q) = (%+v, %q, %v), want fmt=%q tid=%q", item.input, cl, gotFmt, ok, item.wantFmt, tid)
			}
		}

		// Tampered JWT signature must fail VerifyAnyToken.
		tamperedJWT := jwtTok[:len(jwtTok)-1] + "A"
		if tamperedJWT == jwtTok {
			tamperedJWT = jwtTok[:len(jwtTok)-1] + "B"
		}
		if _, _, ok := VerifyAnyToken("dpp", key, tamperedJWT); ok {
			t.Fatal("tampered JWT signature was accepted")
		}
		// Oversized token (>4 KiB) rejected cleanly.
		if ExtractRawToken("dpp", strings.Repeat("a", 5000)) != "" {
			t.Fatal("oversized token not bounded")
		}
		if _, _, ok := VerifyAnyToken("dpp", key, strings.Repeat("a", 5000)); ok {
			t.Fatal("oversized token verified")
		}
	}

	if ChannelGit != 2 || ChannelName(ChannelGit) != "git" {
		t.Fatalf("unexpected existing git channel: id=%d name=%q", ChannelGit, ChannelName(ChannelGit))
	}
	if ChannelRedis != 16 || ChannelPostgres != 17 || ChannelDNS != 18 || ChannelObjectStore != 19 || ChannelGitCommit != 20 || ChannelAIGateway != 21 || ChannelSMTP != 22 || ChannelWebSocket != 23 || ChannelMySQL != 24 || ChannelContainerAPI != 25 || ChannelLDAP != 26 || ChannelMemcached != 27 || ChannelVault != 28 || ChannelConsul != 29 || ChannelEtcd != 30 || ChannelAMQP != 31 || ChannelSearch != 32 || ChannelCanary != 33 || ChannelGRPC != 34 || ChannelMQTT != 35 || ChannelAgentTrap != 36 || ChannelSOCKS != 37 || ChannelMongo != 38 || ChannelKafka != 39 || ChannelNATS != 40 || ChannelRegistry != 41 || ChannelModbus != 42 {
		t.Fatalf("unexpected v3.2..v8.1 channel IDs: redis=%d postgres=%d dns=%d object_store=%d git_commit=%d ai_gateway=%d smtp=%d websocket=%d mysql=%d container_api=%d ldap=%d memcached=%d vault=%d consul=%d etcd=%d amqp=%d search=%d canary=%d grpc=%d mqtt=%d agent_trap=%d socks=%d mongo=%d kafka=%d nats=%d registry=%d modbus=%d",
			ChannelRedis, ChannelPostgres, ChannelDNS, ChannelObjectStore, ChannelGitCommit, ChannelAIGateway, ChannelSMTP, ChannelWebSocket, ChannelMySQL, ChannelContainerAPI, ChannelLDAP, ChannelMemcached, ChannelVault, ChannelConsul, ChannelEtcd, ChannelAMQP, ChannelSearch, ChannelCanary, ChannelGRPC, ChannelMQTT, ChannelAgentTrap, ChannelSOCKS, ChannelMongo, ChannelKafka, ChannelNATS, ChannelRegistry, ChannelModbus)
	}
	if len(channelNames) != 42 {
		t.Fatalf("expected 42 registered channels, got %d", len(channelNames))
	}
	// Exhaustive 1..42 coverage for ChannelName and EncodeToken/VerifyToken round-trip.
	seenNames := make(map[string]uint8, 42)
	for ch := uint8(1); ch <= 42; ch++ {
		name := ChannelName(ch)
		if name == "" || name == "unknown" {
			t.Fatalf("channel %d has invalid name %q", ch, name)
		}
		if prev, dup := seenNames[name]; dup {
			t.Fatalf("duplicate channel name %q for channels %d and %d", name, prev, ch)
		}
		seenNames[name] = ch
		tok, tid, err := EncodeToken("dpp", key, ch, uint16(ch), cid, 100+uint32(ch))
		if err != nil {
			t.Fatalf("EncodeToken channel %d (%s): %v", ch, name, err)
		}
		cl, ok := VerifyToken("dpp", key, tok)
		if !ok || cl.Channel != ch || cl.Depth != uint16(ch) || cl.CampaignID != cid || cl.TokenID != tid {
			t.Fatalf("VerifyToken channel %d (%s) = (%+v, %v)", ch, name, cl, ok)
		}
	}
	if ChannelName(0) != "unknown" || ChannelName(43) != "unknown" {
		t.Fatalf("expected unknown for out-of-range channels: 0=%q 43=%q", ChannelName(0), ChannelName(43))
	}
	if _, _, err := EncodeToken("dpp", key, 0, 0, cid, 1); err == nil {
		t.Fatal("EncodeToken accepted unknown channel 0")
	}
	if _, _, err := EncodeToken("dpp", key, 43, 0, cid, 1); err == nil {
		t.Fatal("EncodeToken accepted unknown channel 43")
	}
}

func TestDeriveCanarySigningKeyDomainIsolation(t *testing.T) {
	w, err := Compile(config.Default)
	if err != nil {
		t.Fatal(err)
	}

	// Default mode (empty explicitKey): SHA-256 over canonical domain-separated message.
	kNil := w.DeriveCanarySigningKey(nil)
	kEmpty := w.DeriveCanarySigningKey([]byte{})
	kFunc := DeriveCanarySigningKey(w.ID(), w.Seed(), w.TokenPrefix(), w.Domain(), nil)
	if kNil != kEmpty || kNil != kFunc {
		t.Fatalf("default canary key mismatch: nil=%x empty=%x func=%x", kNil, kEmpty, kFunc)
	}

	// Verify exact byte-for-byte canonical SHA-256 vector.
	var wantMsg bytes.Buffer
	wantMsg.WriteString("ouroboros-canary-v1|")
	wantMsg.Write([]byte{
		byte(w.Seed() >> 24),
		byte(w.Seed() >> 16),
		byte(w.Seed() >> 8),
		byte(w.Seed()),
	})
	wantMsg.WriteByte('|')
	wantMsg.WriteString(w.ID())
	wantMsg.WriteByte('|')
	wantMsg.WriteString(w.TokenPrefix())
	wantMsg.WriteByte('|')
	wantMsg.WriteString(w.Domain())

	wantDefault := sha256.Sum256(wantMsg.Bytes())
	if kNil != wantDefault {
		t.Fatalf("default canary key = %x, want SHA256(canonicalMsg) = %x", kNil, wantDefault)
	}

	// Hardened explicit HMAC-SHA256 mode: must match HMAC and not mutate caller slice.
	origSecret := []byte("canary-shared-secret-32bytes-key!")
	secretCopy := append([]byte(nil), origSecret...)
	kExplicit := w.DeriveCanarySigningKey(secretCopy)
	if !bytes.Equal(secretCopy, origSecret) {
		t.Fatal("DeriveCanarySigningKey mutated caller explicitKey slice")
	}
	if kExplicit == kNil {
		t.Fatal("explicit HMAC canary key collided with default scenario-derived key")
	}
	mac := hmac.New(sha256.New, origSecret)
	mac.Write(wantMsg.Bytes())
	var wantHMAC [32]byte
	copy(wantHMAC[:], mac.Sum(nil))
	if kExplicit != wantHMAC {
		t.Fatalf("explicit canary key = %x, want HMAC-SHA256 = %x", kExplicit, wantHMAC)
	}

	// Domain isolation against instance signing key and every canonical field.
	if kExplicit == DeriveSigningKey(w.Seed(), origSecret) {
		t.Fatal("canary key collided with DeriveSigningKey")
	}
	if kNil == DeriveSigningKey(w.Seed(), nil) {
		t.Fatal("default canary key collided with DeriveSigningKey(seed, nil)")
	}
	for _, tc := range []struct {
		name string
		got  [32]byte
	}{
		{"diff_worldID", DeriveCanarySigningKey(w.ID()+"x", w.Seed(), w.TokenPrefix(), w.Domain(), nil)},
		{"diff_seed", DeriveCanarySigningKey(w.ID(), w.Seed()+1, w.TokenPrefix(), w.Domain(), nil)},
		{"diff_prefix", DeriveCanarySigningKey(w.ID(), w.Seed(), "alt", w.Domain(), nil)},
		{"diff_domain", DeriveCanarySigningKey(w.ID(), w.Seed(), w.TokenPrefix(), "alt.internal", nil)},
		{"diff_explicit", w.DeriveCanarySigningKey([]byte("other-shared-secret-32bytes-key!!"))},
	} {
		if tc.got == kNil || tc.got == kExplicit {
			t.Errorf("domain isolation failure for %s", tc.name)
		}
	}

	// Nil World must not panic.
	var nilWorld *World
	if got := nilWorld.DeriveCanarySigningKey(nil); got != DeriveCanarySigningKey("", 0, "", "", nil) {
		t.Fatalf("nil World DeriveCanarySigningKey mismatch: %x", got)
	}
}

func TestProgressiveMetaLog2BucketsAndDeterminism(t *testing.T) {
	w, err := Compile(config.Default)
	if err != nil {
		t.Fatal(err)
	}
	cid := "0123456789ab"
	seenETags := map[string]bool{}
	seenBuckets := map[int]bool{}

	for d := 0; d < 5; d++ {
		m1 := w.ProgressiveMeta(cid, d, 1)
		m2 := w.ProgressiveMeta(cid, d, 1)
		b1, err := json.Marshal(m1)
		if err != nil {
			t.Fatal(err)
		}
		b2, _ := json.Marshal(m2)
		if !bytes.Equal(b1, b2) {
			t.Fatalf("ProgressiveMeta depth=%d not deterministic", d)
		}
		if _, err := time.Parse(time.RFC3339, m1.Timestamp); err != nil {
			t.Fatalf("invalid RFC3339 timestamp %q: %v", m1.Timestamp, err)
		}
		if seenETags[m1.ETag] {
			t.Fatalf("duplicate ETag %q", m1.ETag)
		}
		seenETags[m1.ETag] = true

		gotLog2 := int(math.Floor(math.Log2(float64(len(b1)))))
		if gotLog2 != m1.SizeBucket {
			t.Errorf("depth=%d size_bucket=%d len=%d floor(log2)=%d", d, m1.SizeBucket, len(b1), gotLog2)
		}
		seenBuckets[gotLog2] = true
	}
	for b := 8; b <= 12; b++ {
		if !seenBuckets[b] {
			t.Errorf("missing log2 byte bucket b%d (seen=%v)", b, seenBuckets)
		}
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

func TestCloudMetaDeterminismAndAnchor(t *testing.T) {
	w, err := Compile(config.Default)
	if err != nil {
		t.Fatal(err)
	}
	cid := "0123456789ab"
	ts := time.Date(2026, 12, 30, 10, 42, 19, 0, time.FixedZone("JST", 9*3600))
	cm1 := w.CloudMeta(cid, 1, 16, ts)
	cm2 := w.CloudMeta(cid, 1, 16, ts)
	if cm1 != cm2 {
		t.Fatalf("CloudMeta not deterministic: %+v vs %+v", cm1, cm2)
	}
	if !strings.HasPrefix(cm1.AMIID, "ami-0") || len(cm1.AMIID) != 21 {
		t.Fatalf("unexpected AMIID: %q", cm1.AMIID)
	}
	if !strings.HasPrefix(cm1.InstanceID, "i-0") || len(cm1.InstanceID) != 19 {
		t.Fatalf("unexpected InstanceID: %q", cm1.InstanceID)
	}
	if !strings.HasPrefix(cm1.AvailZone, cm1.Region) || len(cm1.AvailZone) != len(cm1.Region)+1 {
		t.Fatalf("unexpected AvailZone %q for region %q", cm1.AvailZone, cm1.Region)
	}
	if cm1.RoleName != "helios-ops-workload-role" {
		t.Fatalf("unexpected RoleName: %q", cm1.RoleName)
	}
	if cm1.LastUpdated != "2026-12-30T01:00:00Z" || cm1.Expiration != "2026-12-30T07:00:00Z" {
		t.Fatalf("unexpected timestamps: updated=%q exp=%q", cm1.LastUpdated, cm1.Expiration)
	}

	cmZero := w.CloudMeta(cid, 0, 16, time.Time{})
	if cmZero.LastUpdated != "2028-01-01T00:00:00Z" || cmZero.Expiration != "2028-01-01T06:00:00Z" {
		t.Fatalf("unexpected zero-time anchor: updated=%q exp=%q", cmZero.LastUpdated, cmZero.Expiration)
	}
}
