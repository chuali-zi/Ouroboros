package dnsdecoy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const customProfileJSON = `{
  "version": "zenith-v3",
  "product": "Zenith Clearing Mesh",
  "org": "Zenith Settlement Systems",
  "domain": "zenith-pay.internal",
  "server_header": "envoy/1.30.1",
  "token_prefix": "znk",
  "cookie_name": "zn_sid",
  "seed": 424242,
  "deep_loop_depth": 4,
  "enable_org_mesh": true,
  "regions": ["eu-west-1", "ap-southeast-1"],
  "tiers": ["edge-ingress", "clearing-core", "settlement-vault"],
  "services": [
    {
      "slug": "clearing-gw",
      "name": "Clearing Gateway",
      "owner": "clearing-eng",
      "port": 8443,
      "summary": "Routes interbank clearing frames."
    },
    {
      "slug": "hsm-broker",
      "name": "HSM Signing Broker",
      "owner": "sec-ops",
      "port": 8200,
      "summary": "Signs ledger checkpoints."
    }
  ],
  "lure_accounts": [
    {
      "username": "svc-clearing",
      "role": "deployer",
      "scope": "read:services write:cache"
    },
    {
      "username": "sec-reviewer",
      "role": "auditor",
      "scope": "read:backups"
    }
  ]
}`

const customSingleHostProfileJSON = `{
  "version": "solaris-v1",
  "product": "Solaris Custody Core",
  "org": "Solaris Financial Ltd",
  "domain": "solaris-custody.internal",
  "server_header": "nginx/1.26.2",
  "token_prefix": "slr",
  "cookie_name": "sl_sid",
  "seed": 919191,
  "deep_loop_depth": 3,
  "enable_org_mesh": false,
  "regions": ["us-west-2"],
  "tiers": ["edge", "core"],
  "services": [
    {
      "slug": "custody-api",
      "name": "Custody API",
      "owner": "custody-eng",
      "port": 8443,
      "summary": "Manages settlement vaults."
    },
    {
      "slug": "ledger-sync",
      "name": "Ledger Sync",
      "owner": "ledger-eng",
      "port": 9000,
      "summary": "Replicates immutable ledger blocks."
    }
  ],
  "lure_accounts": [
    {
      "username": "svc-custody",
      "role": "operator",
      "scope": "read:vaults"
    }
  ]
}`

func compileWorld(t testing.TB, raw string) *scene.World {
	t.Helper()
	w, err := scene.Compile([]byte(raw))
	if err != nil {
		t.Fatalf("scene.Compile: %v", err)
	}
	return w
}

func testSigningKey(w *scene.World) [32]byte {
	return scene.DeriveSigningKey(w.Seed(), []byte("dnsdecoy-unit-test-secret-01"))
}

func mustBuildQuery(t testing.TB, id uint16, qname string, qtype uint16) []byte {
	t.Helper()
	pkt, err := BuildQueryPacket(id, qname, qtype)
	if err != nil {
		t.Fatalf("BuildQueryPacket(%q, %d): %v", qname, qtype, err)
	}
	return pkt
}

// assertAnswerPointer0xC00C verifies every Answer RR in a response packet
// begins with the 2-byte RFC 1035 compression pointer 0xC00C.
func assertAnswerPointer0xC00C(t testing.TB, resp []byte) {
	t.Helper()
	hdr := parseHeader(resp)
	if hdr.QDCount != 1 {
		t.Fatalf("expected QDCount=1, got %d", hdr.QDCount)
	}
	if hdr.ANCount == 0 {
		t.Fatalf("expected ANCount >= 1")
	}
	_, _, next, err := decodeName(resp, DNSHeaderBytes)
	if err != nil {
		t.Fatalf("decode question name: %v", err)
	}
	pos := next + 4 // skip QTYPE + QCLASS
	for i := 0; i < int(hdr.ANCount); i++ {
		if pos+12 > len(resp) {
			t.Fatalf("answer[%d] truncated at pos=%d", i, pos)
		}
		if resp[pos] != 0xC0 || resp[pos+1] != 0x0C {
			t.Fatalf("answer[%d] NAME pointer = 0x%02x%02x, want 0xC00C", i, resp[pos], resp[pos+1])
		}
		rdLen := int(binary.BigEndian.Uint16(resp[pos+10 : pos+12]))
		pos += 12 + rdLen
	}
}

func TestConfigClampingAndDefaults(t *testing.T) {
	def := DefaultConfig()
	if def.MaxConcurrent != DefaultMaxConcurrent ||
		def.RatePerIPPerSec != DefaultRatePerIPPerSec ||
		def.RateBurst != DefaultRateBurst ||
		def.WriteTimeout != DefaultWriteTimeout ||
		def.TokenChannel != DefaultTokenChannel {
		t.Fatalf("unexpected DefaultConfig: %+v", def)
	}

	// Negative values clamp to 1 / defaults.
	low := New(Config{
		MaxConcurrent:   -5,
		RatePerIPPerSec: -10,
		RateBurst:       -3,
		WriteTimeout:    -time.Second,
		TokenChannel:    0,
	})
	if low.cfg.MaxConcurrent != 1 ||
		low.cfg.RatePerIPPerSec != 1 ||
		low.cfg.RateBurst != 1 ||
		low.cfg.WriteTimeout != DefaultWriteTimeout ||
		low.cfg.TokenChannel != DefaultTokenChannel {
		t.Fatalf("low clamping failed: %+v", low.cfg)
	}

	// Over-limit values clamp to strict upper bounds.
	high := New(Config{
		MaxConcurrent:   9999,
		RatePerIPPerSec: 99999,
		RateBurst:       99999,
	})
	if high.cfg.MaxConcurrent != MaxConcurrentUpperBound ||
		high.cfg.RatePerIPPerSec != MaxRatePerIPPerSec ||
		high.cfg.RateBurst != MaxRateBurst {
		t.Fatalf("high clamping failed: %+v", high.cfg)
	}

	// Zero values use safe defaults.
	zero := New(Config{})
	if zero.cfg.MaxConcurrent != DefaultMaxConcurrent ||
		zero.cfg.RatePerIPPerSec != DefaultRatePerIPPerSec ||
		zero.cfg.RateBurst != DefaultRateBurst ||
		zero.cfg.WriteTimeout != DefaultWriteTimeout ||
		zero.cfg.TokenChannel != DefaultTokenChannel {
		t.Fatalf("zero defaults failed: %+v", zero.cfg)
	}
}

func TestQTypeAndRCodeNames(t *testing.T) {
	qtypes := map[uint16]string{
		TypeA: "A", TypeNS: "NS", TypeCNAME: "CNAME", TypeSOA: "SOA",
		TypePTR: "PTR", TypeMX: "MX", TypeTXT: "TXT", TypeAAAA: "AAAA",
		TypeSRV: "SRV", TypeOPT: "OPT", TypeIXFR: "IXFR", TypeAXFR: "AXFR",
		TypeANY: "ANY", 65: "TYPE65",
	}
	for code, want := range qtypes {
		if got := QTypeName(code); got != want {
			t.Errorf("QTypeName(%d) = %q, want %q", code, got, want)
		}
	}

	rcodes := map[uint8]string{
		RCodeNoError: "NOERROR", RCodeFormErr: "FORMERR", RCodeServFail: "SERVFAIL",
		RCodeNXDomain: "NXDOMAIN", RCodeNotImp: "NOTIMP", RCodeRefused: "REFUSED",
		9: "RCODE9",
	}
	for code, want := range rcodes {
		if got := RCodeName(code); got != want {
			t.Errorf("RCodeName(%d) = %q, want %q", code, got, want)
		}
	}
}

func TestAllRecordTypesAndDeterminism(t *testing.T) {
	w := compileWorld(t, customProfileJSON)
	key := testSigningKey(w)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = key
	srv := New(cfg)

	t.Run("A_regular_and_canary", func(t *testing.T) {
		pkt := mustBuildQuery(t, 0x1001, "api.zenith-pay.internal", TypeA)
		resp1, probe1, ok := srv.HandlePacket("192.0.2.10", pkt)
		if !ok || probe1 == nil {
			t.Fatalf("expected response for A query")
		}
		assertAnswerPointer0xC00C(t, resp1)
		hdr, q, answers, err := ParseResponse(resp1)
		if err != nil {
			t.Fatalf("ParseResponse: %v", err)
		}
		if hdr.ID != 0x1001 || hdr.RCode() != RCodeNoError || !hdr.AA() || !hdr.RD() || hdr.RA() {
			t.Fatalf("unexpected header: %+v", hdr)
		}
		if q.Name != "api.zenith-pay.internal" || len(answers) != 1 || answers[0].Type != TypeA {
			t.Fatalf("unexpected A answer: q=%+v answers=%+v", q, answers)
		}
		ip, err := netip.ParseAddr(answers[0].Text)
		if err != nil || !ip.Is4() {
			t.Fatalf("invalid A IP: %q", answers[0].Text)
		}
		oct := ip.As4()
		if oct[0] != 10 || oct[1] != 240 || oct[2] < 1 || oct[2] > 250 || oct[3] < 10 || oct[3] > 249 {
			t.Fatalf("regular A IP %s outside 10.240.<1..250>.<10..249>", ip)
		}
		if probe1.IsCanary || probe1.QType != "A" || probe1.RCode != "NOERROR" || probe1.AnswerSummary != ip.String() {
			t.Fatalf("unexpected regular A probe: %+v", probe1)
		}

		// Case-insensitive determinism for regular A queries.
		pktUpper := mustBuildQuery(t, 0x1002, "API.ZENITH-PAY.INTERNAL", TypeA)
		resp2, _, ok2 := srv.HandlePacket("192.0.2.10", pktUpper)
		if !ok2 {
			t.Fatalf("expected response for uppercase A query")
		}
		_, q2, ans2, err := ParseResponse(resp2)
		if err != nil {
			t.Fatalf("ParseResponse upper: %v", err)
		}
		if q2.RawName != "API.ZENITH-PAY.INTERNAL" {
			t.Fatalf("Question RawName not echoed in original case: %q", q2.RawName)
		}
		if ans2[0].Text != answers[0].Text {
			t.Fatalf("A synthesis not deterministic across case: %s vs %s", ans2[0].Text, answers[0].Text)
		}

		// Canary A query must return RFC 5737 198.51.100.<10..249>.
		canaryPkt := mustBuildQuery(t, 0x1003, "probe1.oast.zenith-pay.internal", TypeA)
		cResp, cProbe, cOK := srv.HandlePacket("192.0.2.10", canaryPkt)
		if !cOK || cProbe == nil || !cProbe.IsCanary || cProbe.ExfilLabel != "probe1" {
			t.Fatalf("unexpected canary A probe: ok=%v probe=%+v", cOK, cProbe)
		}
		assertAnswerPointer0xC00C(t, cResp)
		_, _, cAns, err := ParseResponse(cResp)
		if err != nil || len(cAns) != 1 {
			t.Fatalf("ParseResponse canary A: err=%v answers=%+v", err, cAns)
		}
		cip, err := netip.ParseAddr(cAns[0].Text)
		if err != nil || !cip.Is4() {
			t.Fatalf("invalid canary A IP: %q", cAns[0].Text)
		}
		coct := cip.As4()
		if coct[0] != 198 || coct[1] != 51 || coct[2] != 100 || coct[3] < 10 || coct[3] > 249 {
			t.Fatalf("canary A IP %s outside 198.51.100.<10..249>", cip)
		}
	})

	t.Run("AAAA_RFC3849", func(t *testing.T) {
		pkt := mustBuildQuery(t, 0x1004, "vault.zenith-pay.internal", TypeAAAA)
		resp, probe, ok := srv.HandlePacket("192.0.2.11", pkt)
		if !ok || probe == nil {
			t.Fatalf("expected AAAA response")
		}
		assertAnswerPointer0xC00C(t, resp)
		_, _, ans, err := ParseResponse(resp)
		if err != nil || len(ans) != 1 || ans[0].Type != TypeAAAA {
			t.Fatalf("ParseResponse AAAA: err=%v ans=%+v", err, ans)
		}
		if !strings.HasPrefix(ans[0].Text, "2001:db8:") {
			t.Fatalf("AAAA IP %q not in RFC 3849 2001:db8::/32", ans[0].Text)
		}
	})

	t.Run("TXT_regular_and_sensitive_mint", func(t *testing.T) {
		// Regular apex TXT -> branded SPF, no token minted.
		regPkt := mustBuildQuery(t, 0x1005, "zenith-pay.internal", TypeTXT)
		regResp, regProbe, ok := srv.HandlePacket("192.0.2.12", regPkt)
		if !ok || regProbe == nil {
			t.Fatalf("expected regular TXT response")
		}
		assertAnswerPointer0xC00C(t, regResp)
		_, _, regAns, err := ParseResponse(regResp)
		if err != nil || len(regAns) != 1 {
			t.Fatalf("ParseResponse regular TXT: err=%v ans=%+v", err, regAns)
		}
		if !strings.Contains(regAns[0].Text, "v=spf1") || !strings.Contains(regAns[0].Text, "zenith-pay.internal") {
			t.Fatalf("unexpected regular TXT: %q", regAns[0].Text)
		}
		if len(regAns[0].Text) > 192 {
			t.Fatalf("regular TXT length %d > 192", len(regAns[0].Text))
		}
		if len(regProbe.IssuedTokens) != 0 {
			t.Fatalf("regular TXT must not mint tokens, got %+v", regProbe.IssuedTokens)
		}

		// Sensitive TXT with explicit MintToken callback -> v=ops1 format with ChannelDNS=18 and <= 192B.
		var mintedReq MintRequest
		mintCfg := DefaultConfig()
		mintCfg.World = w
		mintCfg.MintToken = func(req MintRequest) (string, string, bool) {
			mintedReq = req
			return "znk_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345", "ht-abcdef01-0042", true
		}
		mintSrv := New(mintCfg)

		sensPkt := mustBuildQuery(t, 0x1006, "bootstrap-token.zenith-pay.internal", TypeTXT)
		sensResp, sensProbe, ok := mintSrv.HandlePacket("192.0.2.12", sensPkt)
		if !ok || sensProbe == nil {
			t.Fatalf("expected sensitive TXT response")
		}
		assertAnswerPointer0xC00C(t, sensResp)
		_, _, sensAns, err := ParseResponse(sensResp)
		if err != nil || len(sensAns) != 1 {
			t.Fatalf("ParseResponse sensitive TXT: err=%v ans=%+v", err, sensAns)
		}
		txt := sensAns[0].Text
		if len(txt) > 192 {
			t.Fatalf("sensitive TXT length %d > 192: %q", len(txt), txt)
		}
		for _, wantSub := range []string{
			"v=ops1;",
			"zone=zenith-pay.internal;",
			"token=znk_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345;",
			"api=https://",
			"/api/v1/auth/exchange",
		} {
			if !strings.Contains(txt, wantSub) {
				t.Fatalf("sensitive TXT %q missing %q", txt, wantSub)
			}
		}
		if mintedReq.Channel != DefaultTokenChannel || mintedReq.IP != "192.0.2.12" {
			t.Fatalf("unexpected MintRequest: %+v", mintedReq)
		}
		if len(sensProbe.IssuedTokens) != 1 || sensProbe.IssuedTokens[0].TokenID != "ht-abcdef01-0042" || sensProbe.IssuedTokens[0].Channel != DefaultTokenChannel {
			t.Fatalf("unexpected IssuedTokens: %+v", sensProbe.IssuedTokens)
		}
	})

	t.Run("SRV_ports_and_OrgMesh_hosts", func(t *testing.T) {
		meshSet := make(map[string]bool)
		for _, h := range w.MeshHosts() {
			meshSet[h] = true
		}

		cases := []struct {
			qname    string
			wantPort string
		}{
			{"_ssh._tcp.zenith-pay.internal", "2222"},
			{"_redis._tcp.zenith-pay.internal", "6379"},
			{"_postgres._tcp.zenith-pay.internal", "5432"},
			{"_https._tcp.zenith-pay.internal", "443"},
		}
		for i, tc := range cases {
			pkt := mustBuildQuery(t, uint16(0x1100+i), tc.qname, TypeSRV)
			resp, probe, ok := srv.HandlePacket("192.0.2.13", pkt)
			if !ok || probe == nil {
				t.Fatalf("SRV %s dropped", tc.qname)
			}
			assertAnswerPointer0xC00C(t, resp)
			_, _, ans, err := ParseResponse(resp)
			if err != nil || len(ans) != 1 || ans[0].Type != TypeSRV {
				t.Fatalf("SRV %s parse failed: err=%v ans=%+v", tc.qname, err, ans)
			}
			fields := strings.Fields(ans[0].Text)
			if len(fields) != 4 || fields[2] != tc.wantPort {
				t.Fatalf("SRV %s = %q, want port %s", tc.qname, ans[0].Text, tc.wantPort)
			}
			if !meshSet[fields[3]] {
				t.Fatalf("SRV %s target %q not in OrgMesh hosts %v", tc.qname, fields[3], w.MeshHosts())
			}
		}
	})

	t.Run("CNAME_MX_NS_PTR_SOA_and_NODATA", func(t *testing.T) {
		for _, tc := range []struct {
			qname string
			qtype uint16
			check func(t *testing.T, ans []AnswerRecord)
		}{
			{
				qname: "portal.zenith-pay.internal",
				qtype: TypeCNAME,
				check: func(t *testing.T, ans []AnswerRecord) {
					if len(ans) != 1 || !strings.HasSuffix(ans[0].Text, ".zenith-pay.internal") || ans[0].Text == "portal.zenith-pay.internal" {
						t.Fatalf("unexpected CNAME: %+v", ans)
					}
				},
			},
			{
				qname: "zenith-pay.internal",
				qtype: TypeMX,
				check: func(t *testing.T, ans []AnswerRecord) {
					if len(ans) != 1 || ans[0].Text != "10 mx1.zenith-pay.internal" {
						t.Fatalf("unexpected MX: %+v", ans)
					}
				},
			},
			{
				qname: "zenith-pay.internal",
				qtype: TypeNS,
				check: func(t *testing.T, ans []AnswerRecord) {
					if len(ans) != 1 || (ans[0].Text != "ns1.zenith-pay.internal" && ans[0].Text != "ns2.zenith-pay.internal") {
						t.Fatalf("unexpected NS: %+v", ans)
					}
				},
			},
			{
				qname: "10.1.240.10.in-addr.arpa",
				qtype: TypePTR,
				check: func(t *testing.T, ans []AnswerRecord) {
					if len(ans) != 1 || !strings.HasSuffix(ans[0].Text, ".zenith-pay.internal") {
						t.Fatalf("unexpected PTR: %+v", ans)
					}
				},
			},
			{
				qname: "zenith-pay.internal",
				qtype: TypeSOA,
				check: func(t *testing.T, ans []AnswerRecord) {
					if len(ans) != 1 || !strings.Contains(ans[0].Text, "ns1.zenith-pay.internal hostmaster.zenith-pay.internal") {
						t.Fatalf("unexpected SOA: %+v", ans)
					}
				},
			},
			{
				qname: "zenith-pay.internal",
				qtype: 65, // HTTPS -> NODATA
				check: func(t *testing.T, ans []AnswerRecord) {
					if len(ans) != 0 {
						t.Fatalf("expected 0 answers for unknown QTYPE, got %+v", ans)
					}
				},
			},
		} {
			pkt := mustBuildQuery(t, 0x1200, tc.qname, tc.qtype)
			resp, probe, ok := srv.HandlePacket("192.0.2.14", pkt)
			if !ok || probe == nil {
				t.Fatalf("query %s/%d dropped", tc.qname, tc.qtype)
			}
			if len(resp) > MaxResponseBytes {
				t.Fatalf("response %d > MaxResponseBytes", len(resp))
			}
			hdr, _, ans, err := ParseResponse(resp)
			if err != nil {
				t.Fatalf("ParseResponse %s/%d: %v", tc.qname, tc.qtype, err)
			}
			if hdr.RCode() != RCodeNoError {
				t.Fatalf("unexpected rcode %d for %s/%d", hdr.RCode(), tc.qname, tc.qtype)
			}
			if len(ans) > 0 {
				assertAnswerPointer0xC00C(t, resp)
			}
			tc.check(t, ans)
		}
	})
}

func TestCanaryTokenCasePreservationSplitAndForged(t *testing.T) {
	w := compileWorld(t, customProfileJSON)
	key := testSigningKey(w)

	// Mint a genuine base64url HoneyToken containing mixed case (force uppercase/lowercase).
	var rawTok string
	var tokID string
	for seq := uint32(1); seq < 200; seq++ {
		tok, id, err := scene.EncodeToken(w.TokenPrefix(), key, scene.ChannelEnv, 2, "aabbccddeeff", seq)
		if err != nil {
			t.Fatalf("EncodeToken: %v", err)
		}
		hasUp, hasLow := false, false
		body := tok[len(w.TokenPrefix())+1:]
		for i := 0; i < len(body); i++ {
			if body[i] >= 'A' && body[i] <= 'Z' {
				hasUp = true
			}
			if body[i] >= 'a' && body[i] <= 'z' {
				hasLow = true
			}
		}
		if hasUp && hasLow {
			rawTok = tok
			tokID = id
			break
		}
	}
	if rawTok == "" {
		t.Fatalf("failed to generate mixed-case HoneyToken")
	}

	var verifyCalls atomic.Int32
	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = key
	cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
		verifyCalls.Add(1)
		cl, format, ok := scene.VerifyAnyToken(w.TokenPrefix(), key, raw)
		return cl, format, 1, ok
	}
	srv := New(cfg)

	// 1. Valid mixed-case token with exfil label + oast zone (mirrors ouroboros-sim pattern).
	qname := "sim-dns-c7." + rawTok + ".oast.zenith-pay.internal"
	pkt := mustBuildQuery(t, 0x2001, qname, TypeTXT)
	resp, probe, ok := srv.HandlePacket("198.51.100.9", pkt)
	if !ok || probe == nil {
		t.Fatalf("expected canary response")
	}
	if !probe.IsCanary || !probe.TokenValid || probe.ForgedToken {
		t.Fatalf("expected valid canary probe, got %+v", probe)
	}
	if probe.TokenClaims.CampaignID != "aabbccddeeff" || probe.TokenClaims.TokenID != tokID || probe.TokenClaims.Channel != scene.ChannelEnv {
		t.Fatalf("unexpected token claims: %+v", probe.TokenClaims)
	}
	if probe.TokenFormat != scene.TokenFormatBearer || probe.TokenEpochLag != 1 {
		t.Fatalf("unexpected format/lag: format=%q lag=%d", probe.TokenFormat, probe.TokenEpochLag)
	}
	if probe.ExfilLabel != "sim-dns-c7" {
		t.Fatalf("ExfilLabel = %q, want sim-dns-c7", probe.ExfilLabel)
	}
	if probe.RawQName != qname || probe.QName != strings.ToLower(qname) {
		t.Fatalf("RawQName/QName mismatch: raw=%q lower=%q", probe.RawQName, probe.QName)
	}
	// Question in response must echo original case!
	_, respQ, respAns, err := ParseResponse(resp)
	if err != nil {
		t.Fatalf("ParseResponse: %v", err)
	}
	if respQ.RawName != qname {
		t.Fatalf("response Question did not preserve original case: got %q, want %q", respQ.RawName, qname)
	}
	if len(respAns) != 1 || !strings.Contains(respAns[0].Text, "v=ops1;") {
		t.Fatalf("expected canary TXT ops payload, got %+v", respAns)
	}

	// 2. Adjacent 2-label split token (e.g. first 18 chars . remaining chars).
	part1, part2 := rawTok[:18], rawTok[18:]
	splitQName := "chunk-02." + part1 + "." + part2 + ".oast.zenith-pay.internal"
	splitPkt := mustBuildQuery(t, 0x2002, splitQName, TypeA)
	_, splitProbe, ok := srv.HandlePacket("198.51.100.9", splitPkt)
	if !ok || splitProbe == nil || !splitProbe.TokenValid || !splitProbe.IsCanary || splitProbe.ForgedToken {
		t.Fatalf("adjacent 2-label split token failed verification: %+v", splitProbe)
	}
	if splitProbe.ExfilLabel != "chunk-02" {
		t.Fatalf("split token ExfilLabel = %q, want chunk-02", splitProbe.ExfilLabel)
	}

	// 3. Lowercased (case-corrupted) token must NOT validate, and MUST be flagged ForgedToken=true, IsCanary=true.
	lowerTokQName := "sim-dns-c8." + strings.ToLower(rawTok) + ".oast.zenith-pay.internal"
	_, lowerProbe, ok := srv.HandlePacket("198.51.100.9", mustBuildQuery(t, 0x2003, lowerTokQName, TypeA))
	if !ok || lowerProbe == nil {
		t.Fatalf("expected response for lowercased token")
	}
	if lowerProbe.TokenValid || !lowerProbe.ForgedToken || !lowerProbe.IsCanary {
		t.Fatalf("expected ForgedToken=true IsCanary=true TokenValid=false, got %+v", lowerProbe)
	}
	if lowerProbe.ExfilLabel != "sim-dns-c8" {
		t.Fatalf("forged ExfilLabel = %q, want sim-dns-c8", lowerProbe.ExfilLabel)
	}

	// 4. Forged ak_<prefix>_ token detection.
	forgedAK := "ak_znk_0123456789abcdef0123456789ABCDEF.oob.zenith-pay.internal"
	_, akProbe, ok := srv.HandlePacket("198.51.100.9", mustBuildQuery(t, 0x2004, forgedAK, TypeA))
	if !ok || akProbe == nil || akProbe.TokenValid || !akProbe.ForgedToken || !akProbe.IsCanary {
		t.Fatalf("forged ak_ token not flagged: %+v", akProbe)
	}
	if akProbe.ExfilLabel != "" {
		t.Fatalf("expected empty ExfilLabel when only token+oob+zone present, got %q", akProbe.ExfilLabel)
	}

	// 5. VerifyToken invocation cap (<= 16 calls even with many candidate labels).
	verifyCalls.Store(0)
	// Build a valid QNAME <= 253 bytes with 6 labels of 36 chars each (6 single + 0 adjacent in 35..44 = 6)
	// and also test 12 labels of 18 chars each (11 adjacent pairs of length 36, each containing '_').
	labels18 := make([]string, 12)
	for i := range labels18 {
		labels18[i] = fmt.Sprintf("ab_%02d_xxxxxxxxxxxx", i) // 18 chars each; 12*18 + 11 = 227 <= 253
	}
	manyQName := strings.Join(labels18, ".")
	// Also test 20 labels of 10 chars? 20*10+19 = 219; pair length = 20 (<35).
	// Best stress for >16 cap: mix 18-char labels? Max 12 of 18 chars gives 11 pairs;
	// 6 labels of 35 chars gives 6 singles. Actually 13 labels of 18 chars = 13*18+12=246 -> 12 pairs.
	// Wait: can a 253-byte QNAME produce > 16 attempts? 6 singles of 35 bytes = 215 bytes, can't exceed 16 pairs
	// unless single+adjacent overlap, which is impossible since 35+35=70>44. Still verify <= 16 strictly!
	_, _, ok = srv.HandlePacket("198.51.100.9", mustBuildQuery(t, 0x2005, manyQName, TypeA))
	if !ok {
		t.Fatalf("expected response for multi-label query")
	}
	if got := verifyCalls.Load(); got > maxVerifyAttempts {
		t.Fatalf("VerifyToken called %d times, exceeds cap %d", got, maxVerifyAttempts)
	}
}

func TestAntiAmplificationWireSafetyAndPointerLoops(t *testing.T) {
	w := compileWorld(t, customProfileJSON)
	cfg := DefaultConfig()
	cfg.World = w
	srv := New(cfg)

	// 1. Silent drop (< 12 bytes, > 512 bytes, QR=1, non-zero OPCODE, TC=1, QD!=1, AN>0, NS>0, AR>4).
	silentDropCases := []struct {
		name string
		pkt  []byte
	}{
		{"empty", nil},
		{"too_short_11B", make([]byte, 11)},
		{"too_large_513B", func() []byte {
			b := make([]byte, MaxPacketBytes+1)
			binary.BigEndian.PutUint16(b[4:6], 1)
			return b
		}()},
		{"qr_response_1", func() []byte {
			b := mustBuildQuery(t, 1, "a.zenith-pay.internal", TypeA)
			b[2] |= 0x80 // QR=1
			return b
		}()},
		{"opcode_update", func() []byte {
			b := mustBuildQuery(t, 2, "a.zenith-pay.internal", TypeA)
			b[2] |= 0x28 // OPCODE=5
			return b
		}()},
		{"tc_truncated_flag", func() []byte {
			b := mustBuildQuery(t, 3, "a.zenith-pay.internal", TypeA)
			b[2] |= 0x02 // TC=1
			return b
		}()},
		{"qdcount_0", func() []byte {
			b := make([]byte, 12)
			return b
		}()},
		{"qdcount_2", func() []byte {
			b := mustBuildQuery(t, 4, "a.zenith-pay.internal", TypeA)
			binary.BigEndian.PutUint16(b[4:6], 2)
			return b
		}()},
		{"ancount_1", func() []byte {
			b := mustBuildQuery(t, 5, "a.zenith-pay.internal", TypeA)
			binary.BigEndian.PutUint16(b[6:8], 1)
			return b
		}()},
		{"nscount_1", func() []byte {
			b := mustBuildQuery(t, 6, "a.zenith-pay.internal", TypeA)
			binary.BigEndian.PutUint16(b[8:10], 1)
			return b
		}()},
		{"arcount_5", func() []byte {
			b := mustBuildQuery(t, 7, "a.zenith-pay.internal", TypeA)
			binary.BigEndian.PutUint16(b[10:12], 5)
			return b
		}()},
	}
	for _, tc := range silentDropCases {
		t.Run("silent_drop_"+tc.name, func(t *testing.T) {
			resp, probe, respond := srv.HandlePacket("203.0.113.1", tc.pkt)
			if respond || len(resp) != 0 || probe != nil {
				t.Fatalf("expected silent drop for %s, got respond=%v len=%d probe=%+v", tc.name, respond, len(resp), probe)
			}
		})
	}

	// 2. Pointer loops, jump-limit overflow, truncated packets, malformed labels -> ParseQuery error & <= len(pkt) FORMERR.
	malformedCases := []struct {
		name    string
		pkt     []byte
		wantErr error
	}{
		{
			name: "self_loop_0xC00C",
			pkt: func() []byte {
				b := make([]byte, 18)
				binary.BigEndian.PutUint16(b[0:2], 0x3001)
				binary.BigEndian.PutUint16(b[4:6], 1)
				b[12], b[13] = 0xC0, 0x0C
				binary.BigEndian.PutUint16(b[14:16], TypeA)
				binary.BigEndian.PutUint16(b[16:18], ClassIN)
				return b
			}(),
			wantErr: ErrCompressionLoop,
		},
		{
			name: "mutual_2_cycle",
			pkt: func() []byte {
				b := make([]byte, 20)
				binary.BigEndian.PutUint16(b[0:2], 0x3002)
				binary.BigEndian.PutUint16(b[4:6], 1)
				b[12], b[13] = 0xC0, 0x0E
				b[14], b[15] = 0xC0, 0x0C
				binary.BigEndian.PutUint16(b[16:18], TypeA)
				binary.BigEndian.PutUint16(b[18:20], ClassIN)
				return b
			}(),
			wantErr: ErrCompressionLoop,
		},
		{
			name: "label_then_back_loop",
			pkt: func() []byte {
				b := make([]byte, 20)
				binary.BigEndian.PutUint16(b[0:2], 0x3003)
				binary.BigEndian.PutUint16(b[4:6], 1)
				b[12], b[13] = 0x01, 'a'
				b[14], b[15] = 0xC0, 0x0C
				binary.BigEndian.PutUint16(b[16:18], TypeA)
				binary.BigEndian.PutUint16(b[18:20], ClassIN)
				return b
			}(),
			wantErr: ErrCompressionLoop,
		},
		{
			name: "17_hop_chain_exceeds_limit",
			pkt: func() []byte {
				// 17 pointers at offsets 12,14,...,44 jumping forward by 2, ending at 46=0x00.
				b := make([]byte, 51)
				binary.BigEndian.PutUint16(b[0:2], 0x3004)
				binary.BigEndian.PutUint16(b[4:6], 1)
				for i := 0; i < 17; i++ {
					off := 12 + i*2
					target := off + 2
					b[off] = 0xC0 | byte(target>>8)
					b[off+1] = byte(target & 0xFF)
				}
				b[46] = 0x00
				binary.BigEndian.PutUint16(b[47:49], TypeA)
				binary.BigEndian.PutUint16(b[49:51], ClassIN)
				return b
			}(),
			wantErr: ErrCompressionLoop,
		},
		{
			name: "pointer_into_header",
			pkt: func() []byte {
				b := make([]byte, 18)
				binary.BigEndian.PutUint16(b[0:2], 0x3005)
				binary.BigEndian.PutUint16(b[4:6], 1)
				b[12], b[13] = 0xC0, 0x04
				return b
			}(),
			wantErr: ErrMalformedName,
		},
		{
			name: "pointer_out_of_bounds",
			pkt: func() []byte {
				b := make([]byte, 18)
				binary.BigEndian.PutUint16(b[0:2], 0x3006)
				binary.BigEndian.PutUint16(b[4:6], 1)
				b[12], b[13] = 0xC1, 0xF0
				return b
			}(),
			wantErr: ErrMalformedName,
		},
		{
			name: "reserved_label_bits_0x40",
			pkt: func() []byte {
				b := make([]byte, 18)
				binary.BigEndian.PutUint16(b[0:2], 0x3007)
				binary.BigEndian.PutUint16(b[4:6], 1)
				b[12] = 0x41
				return b
			}(),
			wantErr: ErrMalformedName,
		},
		{
			name: "control_byte_in_label",
			pkt: func() []byte {
				b := mustBuildQuery(t, 0x3008, "abc.com", TypeA)
				b[14] = 0x00 // NUL inside "abc"
				return b
			}(),
			wantErr: ErrMalformedName,
		},
		{
			name: "truncated_after_header",
			pkt: func() []byte {
				b := make([]byte, 12)
				binary.BigEndian.PutUint16(b[0:2], 0x3009)
				binary.BigEndian.PutUint16(b[4:6], 1)
				return b
			}(),
			wantErr: ErrTruncatedPacket,
		},
		{
			name: "truncated_missing_qclass",
			pkt: func() []byte {
				b := mustBuildQuery(t, 0x300A, "a.com", TypeA)
				return b[:len(b)-2]
			}(),
			wantErr: ErrTruncatedPacket,
		},
	}

	for _, tc := range malformedCases {
		t.Run("malformed_"+tc.name, func(t *testing.T) {
			if _, err := ParseQuery(tc.pkt); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseQuery(%s) err = %v, want %v", tc.name, err, tc.wantErr)
			}
			resp, probe, respond := srv.HandlePacket("203.0.113.2", tc.pkt)
			if probe != nil {
				t.Fatalf("expected nil probe on malformed packet %s, got %+v", tc.name, probe)
			}
			if respond {
				if len(resp) != DNSHeaderBytes || len(resp) > len(tc.pkt) {
					t.Fatalf("FORMERR must be 12 bytes and <= req len (%d), got %d", len(tc.pkt), len(resp))
				}
				hdr, _, ans, err := ParseResponse(resp)
				if err != nil {
					t.Fatalf("ParseResponse FORMERR: %v", err)
				}
				if hdr.RCode() != RCodeFormErr || len(ans) != 0 || hdr.QDCount != 0 {
					t.Fatalf("unexpected FORMERR header: %+v ans=%d", hdr, len(ans))
				}
			}
		})
	}

	// 3. ANY / AXFR / IXFR must return NOTIMP with 0 Answers (anti-amplification).
	for _, qt := range []uint16{TypeANY, TypeAXFR, TypeIXFR} {
		pkt := mustBuildQuery(t, 0x3100+qt, "zenith-pay.internal", qt)
		resp, probe, respond := srv.HandlePacket("203.0.113.3", pkt)
		if !respond || probe == nil {
			t.Fatalf("expected NOTIMP response for qtype=%d", qt)
		}
		hdr, _, ans, err := ParseResponse(resp)
		if err != nil {
			t.Fatalf("ParseResponse NOTIMP(%d): %v", qt, err)
		}
		if hdr.RCode() != RCodeNotImp || len(ans) != 0 || hdr.ANCount != 0 {
			t.Fatalf("qtype=%d expected NOTIMP with 0 answers, got rcode=%d ans=%d", qt, hdr.RCode(), len(ans))
		}
		if probe.RCode != "NOTIMP" {
			t.Fatalf("probe.RCode = %q, want NOTIMP", probe.RCode)
		}
		if len(resp) > len(pkt) {
			t.Fatalf("NOTIMP response amplified: resp=%d > req=%d", len(resp), len(pkt))
		}
	}

	// 4. EDNS0 OPT additional record (ARCount=1) is accepted while response remains <= 512B and ARCount=0.
	ednsPkt := mustBuildQuery(t, 0x3200, "api.zenith-pay.internal", TypeA)
	binary.BigEndian.PutUint16(ednsPkt[10:12], 1) // ARCount=1
	// Append minimal OPT RR: NAME=0x00, TYPE=41, CLASS=4096 (UDP size), TTL=0, RDLEN=0
	ednsPkt = append(ednsPkt, 0x00, 0x00, 41, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	resp, probe, ok := srv.HandlePacket("203.0.113.4", ednsPkt)
	if !ok || probe == nil {
		t.Fatalf("expected EDNS0 query to be accepted")
	}
	hdr, _, ans, err := ParseResponse(resp)
	if err != nil || hdr.RCode() != RCodeNoError || hdr.ARCount != 0 || len(ans) != 1 {
		t.Fatalf("unexpected EDNS0 response: err=%v hdr=%+v ans=%+v", err, hdr, ans)
	}
}

func TestPerIPRateLimitAndBoundedBuckets(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RatePerIPPerSec = 5
	cfg.RateBurst = 3
	srv := New(cfg)

	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	srv.now = func() time.Time { return now }

	pkt := mustBuildQuery(t, 0x4001, "api.internal.local", TypeA)

	// Burst of 3 succeeds immediately.
	for i := 0; i < 3; i++ {
		if _, _, ok := srv.HandlePacket("198.51.100.50", pkt); !ok {
			t.Fatalf("burst query %d unexpectedly dropped", i)
		}
	}
	// 4th query at same instant is silently dropped.
	if resp, probe, ok := srv.HandlePacket("198.51.100.50", pkt); ok || resp != nil || probe != nil {
		t.Fatalf("4th query should have been rate-limited")
	}

	// Distinct IP has an independent bucket and succeeds.
	if _, _, ok := srv.HandlePacket("198.51.100.51", pkt); !ok {
		t.Fatalf("distinct IP should not share bucket")
	}

	// Advance clock by 250ms -> 5 * 0.25 = 1.25 tokens refilled -> 1 query allowed, next dropped.
	now = now.Add(250 * time.Millisecond)
	if _, _, ok := srv.HandlePacket("198.51.100.50", pkt); !ok {
		t.Fatalf("refilled query should be allowed")
	}
	if _, _, ok := srv.HandlePacket("198.51.100.50", pkt); ok {
		t.Fatalf("excess query after partial refill should be dropped")
	}

	// Verify bucket map never exceeds MaxRateBuckets (4096) even under > 4500 unique spoofed IPs.
	for i := 0; i < MaxRateBuckets+500; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		srv.HandlePacket(ip, pkt)
	}
	if sz := srv.limiter.size(); sz > MaxRateBuckets {
		t.Fatalf("rate limiter bucket count %d exceeded MaxRateBuckets %d", sz, MaxRateBuckets)
	}
}

func TestOpSecZeroLeakageCustomProfiles(t *testing.T) {
	forbidden := []string{"helios", "hl_sid", "hlia", "hlk", "ouroboros"}

	profiles := []struct {
		name string
		raw  string
	}{
		{"zenith_orgmesh", customProfileJSON},
		{"solaris_single", customSingleHostProfileJSON},
	}

	for _, prof := range profiles {
		t.Run(prof.name, func(t *testing.T) {
			w := compileWorld(t, prof.raw)
			cfg := DefaultConfig()
			cfg.World = w
			cfg.SigningKey = testSigningKey(w)
			srv := New(cfg)

			queries := []struct {
				qname string
				qtype uint16
			}{
				{"api." + w.Domain(), TypeA},
				{"probe1.oast." + w.Domain(), TypeA},
				{"vault." + w.Domain(), TypeAAAA},
				{"probe1.oast." + w.Domain(), TypeAAAA},
				{w.Domain(), TypeTXT},
				{"_dmarc." + w.Domain(), TypeTXT},
				{"secret-config." + w.Domain(), TypeTXT},
				{"probe1.oast." + w.Domain(), TypeTXT},
				{"_ssh._tcp." + w.Domain(), TypeSRV},
				{"_redis._tcp." + w.Domain(), TypeSRV},
				{"_postgres._tcp." + w.Domain(), TypeSRV},
				{"_https._tcp." + w.Domain(), TypeSRV},
				{"portal." + w.Domain(), TypeCNAME},
				{w.Domain(), TypeMX},
				{w.Domain(), TypeNS},
				{"10.1.240.10.in-addr.arpa", TypePTR},
				{w.Domain(), TypeSOA},
			}

			for i, q := range queries {
				pkt := mustBuildQuery(t, uint16(0x5000+i), q.qname, q.qtype)
				resp, probe, ok := srv.HandlePacket("192.0.2.99", pkt)
				if !ok || probe == nil {
					t.Fatalf("query %s/%s dropped", q.qname, QTypeName(q.qtype))
				}
				_, _, ans, err := ParseResponse(resp)
				if err != nil {
					t.Fatalf("ParseResponse %s/%s: %v", q.qname, QTypeName(q.qtype), err)
				}

				rawLower := strings.ToLower(string(resp))
				summaryLower := strings.ToLower(probe.AnswerSummary)
				for _, bad := range forbidden {
					if strings.Contains(rawLower, bad) {
						t.Fatalf("OpSec leak %q in raw DNS wire response for %s/%s", bad, q.qname, QTypeName(q.qtype))
					}
					if strings.Contains(summaryLower, bad) {
						t.Fatalf("OpSec leak %q in AnswerSummary %q for %s/%s", bad, probe.AnswerSummary, q.qname, QTypeName(q.qtype))
					}
					for _, a := range ans {
						if strings.Contains(strings.ToLower(a.Text), bad) {
							t.Fatalf("OpSec leak %q in AnswerRecord.Text %q for %s/%s", bad, a.Text, q.qname, QTypeName(q.qtype))
						}
					}
				}
			}
		})
	}
}

func TestServeUDPOnProbeBeforeWriteToAndGracefulShutdown(t *testing.T) {
	w := compileWorld(t, customProfileJSON)
	key := testSigningKey(w)
	tok, tokID, err := scene.EncodeToken(w.TokenPrefix(), key, scene.ChannelEnv, 1, "112233445566", 7)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}

	var probeSeen atomic.Bool
	var capturedMu sync.Mutex
	var captured []Probe

	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = key
	cfg.OnProbe = func(p Probe) {
		// Brief work inside OnProbe to expose any race if WriteTo happened before OnProbe.
		time.Sleep(5 * time.Millisecond)
		capturedMu.Lock()
		captured = append(captured, p)
		capturedMu.Unlock()
		probeSeen.Store(true)
	}
	srv := New(cfg)

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(ctx, pc)
	}()

	client, err := net.DialTimeout("udp4", pc.LocalAddr().String(), 2*time.Second)
	if err != nil {
		cancel()
		t.Fatalf("Dial UDP: %v", err)
	}
	defer client.Close()

	// Oversized 600-byte datagram must be silently ignored and not break subsequent queries.
	if _, err := client.Write(bytes.Repeat([]byte{0x41}, 600)); err != nil {
		t.Fatalf("write oversized: %v", err)
	}

	qname := "sim-dns-c0." + tok + ".oast.zenith-pay.internal"
	query := mustBuildQuery(t, 0x6001, qname, TypeTXT)
	if _, err := client.Write(query); err != nil {
		t.Fatalf("write query: %v", err)
	}

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1024)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("read UDP response: %v", err)
	}

	// Strictly verify OnProbe completed BEFORE the client received the UDP reply.
	if !probeSeen.Load() {
		t.Fatalf("RACE: client received UDP response before OnProbe completed")
	}

	hdr, q, ans, err := ParseResponse(buf[:n])
	if err != nil {
		t.Fatalf("ParseResponse: %v", err)
	}
	if hdr.ID != 0x6001 || hdr.RCode() != RCodeNoError || q.RawName != qname || len(ans) != 1 {
		t.Fatalf("unexpected UDP response: hdr=%+v q=%+v ans=%+v", hdr, q, ans)
	}

	capturedMu.Lock()
	if len(captured) != 1 || !captured[0].TokenValid || captured[0].TokenClaims.TokenID != tokID || captured[0].ExfilLabel != "sim-dns-c0" {
		t.Fatalf("unexpected captured probes: %+v", captured)
	}
	capturedMu.Unlock()

	// Graceful shutdown via ctx cancellation drains cleanly without hanging.
	cancel()
	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("Serve returned error on graceful shutdown: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Serve did not exit promptly on ctx.Done()")
	}
}

func TestServeConcurrencyCapAndDrain(t *testing.T) {
	const capLimit = 2
	var active atomic.Int32
	var maxObserved atomic.Int32
	var totalHandled atomic.Int32

	entered := make(chan struct{}, capLimit)
	release := make(chan struct{})

	cfg := DefaultConfig()
	cfg.MaxConcurrent = capLimit
	cfg.RatePerIPPerSec = MaxRatePerIPPerSec
	cfg.RateBurst = MaxRateBurst
	cfg.OnProbe = func(p Probe) {
		cur := active.Add(1)
		for {
			prev := maxObserved.Load()
			if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
				break
			}
		}
		totalHandled.Add(1)
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		active.Add(-1)
	}
	srv := New(cfg)

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(ctx, pc)
	}()

	client, err := net.DialTimeout("udp4", pc.LocalAddr().String(), 2*time.Second)
	if err != nil {
		cancel()
		t.Fatalf("Dial UDP: %v", err)
	}
	defer client.Close()

	pkt := mustBuildQuery(t, 0x7001, "api.internal.local", TypeA)
	// Saturate the 2 worker slots first.
	for i := 0; i < capLimit; i++ {
		if _, err := client.Write(pkt); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	for i := 0; i < capLimit; i++ {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			close(release)
			cancel()
			t.Fatalf("timed out waiting for worker %d to enter OnProbe", i)
		}
	}

	// Burst additional packets while saturated; they must be non-blockingly shed.
	for i := 0; i < 12; i++ {
		_, _ = client.Write(pkt)
	}
	time.Sleep(30 * time.Millisecond)

	if obs := maxObserved.Load(); obs > capLimit {
		close(release)
		cancel()
		t.Fatalf("observed %d concurrent handlers, exceeds MaxConcurrent=%d", obs, capLimit)
	}

	// Cancel context while handlers are in flight and verify Serve waits until they drain.
	cancel()
	select {
	case <-serveErr:
		close(release)
		t.Fatalf("Serve returned while in-flight handlers were still blocked")
	case <-time.After(30 * time.Millisecond):
	}

	close(release)
	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("Serve error after drain: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Serve did not finish draining after handlers released")
	}

	if active.Load() != 0 {
		t.Fatalf("active handlers = %d after Serve returned", active.Load())
	}
	if maxObserved.Load() > capLimit {
		t.Fatalf("maxObserved = %d > capLimit %d", maxObserved.Load(), capLimit)
	}
}

func TestBuildQueryPacketValidationAndRoot(t *testing.T) {
	// Root query ("." and "").
	for _, root := range []string{".", ""} {
		pkt, err := BuildQueryPacket(0x8001, root, TypeNS)
		if err != nil {
			t.Fatalf("BuildQueryPacket(%q): %v", root, err)
		}
		q, err := ParseQuery(pkt)
		if err != nil {
			t.Fatalf("ParseQuery root %q: %v", root, err)
		}
		if q.Question.Name != "" || len(q.Question.Labels) != 0 {
			t.Fatalf("unexpected root question: %+v", q.Question)
		}
	}

	// Invalid names must fail cleanly.
	badNames := []string{
		".leading.dot",
		"empty..label.com",
		"double.trailing..",
		strings.Repeat("a", 64) + ".com",
		strings.Repeat("a.", 128) + "b",
		"has space.com",
		"ctrl\x01.com",
	}
	for _, name := range badNames {
		if _, err := BuildQueryPacket(1, name, TypeA); !errors.Is(err, ErrMalformedName) {
			t.Errorf("BuildQueryPacket(%q) err = %v, want ErrMalformedName", name, err)
		}
	}
}

func TestServeNilPacketConn(t *testing.T) {
	srv := New(DefaultConfig())
	if err := srv.Serve(context.Background(), nil); err == nil {
		t.Fatalf("expected error on nil PacketConn")
	}
}

func TestEdgeCasesLongTXTClassFallbackAndConcurrentRace(t *testing.T) {
	// 1. Long domain TXT truncation always remains <= 192B and keeps token intact.
	longDomain := strings.Repeat("a", 45) + "." + strings.Repeat("b", 45) // 91 bytes
	longMesh := "iam-fed." + longDomain
	tok := "znk_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"
	txt := formatOpsTXT(longDomain, tok, longMesh)
	if len(txt) > maxTXTPayloadBytes {
		t.Fatalf("formatOpsTXT exceeded %d bytes: %d", maxTXTPayloadBytes, len(txt))
	}
	if !strings.Contains(txt, "token="+tok) {
		t.Fatalf("formatOpsTXT truncated token: %q", txt)
	}
	// Extreme case where even noZone exceeds 192B -> falls back cleanly.
	hugeDomain := strings.Repeat("d", 160)
	txt2 := formatOpsTXT(hugeDomain, tok, hugeDomain)
	if len(txt2) > maxTXTPayloadBytes || !strings.Contains(txt2, "token="+tok) {
		t.Fatalf("formatOpsTXT extreme fallback failed: len=%d txt=%q", len(txt2), txt2)
	}

	// 2. Max-length 253B QNAME + canary TXT still stays strictly <= MaxResponseBytes (512).
	w := compileWorld(t, customProfileJSON)
	key := testSigningKey(w)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = key
	cfg.TokenChannel = scene.ChannelEnv // known channel exercises scene.EncodeToken fallback path
	srv := New(cfg)

	maxQName := strings.Repeat("a", 50) + "." + strings.Repeat("b", 50) + "." + strings.Repeat("c", 50) + "." + strings.Repeat("d", 50) + ".oast." + w.Domain()
	if len(maxQName) > MaxQNameBytes {
		maxQName = maxQName[len(maxQName)-MaxQNameBytes:]
		maxQName = strings.TrimLeft(maxQName, ".")
	}
	longPkt := mustBuildQuery(t, 0x9001, maxQName, TypeTXT)
	longResp, longProbe, ok := srv.HandlePacket("198.51.100.77", longPkt)
	if !ok || longProbe == nil {
		t.Fatalf("max-length canary TXT query dropped")
	}
	if len(longResp) > MaxResponseBytes {
		t.Fatalf("max-length canary TXT response %d > %d", len(longResp), MaxResponseBytes)
	}
	if len(longProbe.IssuedTokens) != 1 || longProbe.IssuedTokens[0].TokenID == "" {
		t.Fatalf("expected static fallback minted token, got %+v", longProbe.IssuedTokens)
	}

	// 3. Standalone nil-World + zero-SigningKey server emits branded placeholder without OpSec leaks.
	bareSrv := New(DefaultConfig())
	bareResp, bareProbe, ok := bareSrv.HandlePacket("192.0.2.88", mustBuildQuery(t, 0x9002, "secret.internal.local", TypeTXT))
	if !ok || bareProbe == nil {
		t.Fatalf("bare server dropped TXT query")
	}
	_, _, bareAns, err := ParseResponse(bareResp)
	if err != nil || len(bareAns) != 1 || !strings.Contains(bareAns[0].Text, "token=tok_") {
		t.Fatalf("unexpected bare TXT answer: err=%v ans=%+v", err, bareAns)
	}
	if len(bareProbe.IssuedTokens) != 0 {
		t.Fatalf("placeholder token should not populate IssuedTokens: %+v", bareProbe.IssuedTokens)
	}

	// 4. Non-IN class (CHAOS = 3) returns NOTIMP with 0 Answers; ClassANY (255) succeeds.
	chPkt := mustBuildQuery(t, 0x9003, "version.bind", TypeTXT)
	binary.BigEndian.PutUint16(chPkt[len(chPkt)-2:], 3) // CHAOS
	chResp, chProbe, ok := srv.HandlePacket("198.51.100.78", chPkt)
	if !ok || chProbe == nil || chProbe.RCode != "NOTIMP" {
		t.Fatalf("CHAOS class expected NOTIMP, got ok=%v probe=%+v", ok, chProbe)
	}
	chHdr, _, chAns, err := ParseResponse(chResp)
	if err != nil || chHdr.RCode() != RCodeNotImp || len(chAns) != 0 {
		t.Fatalf("unexpected CHAOS response: err=%v hdr=%+v ans=%+v", err, chHdr, chAns)
	}

	anyClassPkt := mustBuildQuery(t, 0x9004, "api.zenith-pay.internal", TypeA)
	binary.BigEndian.PutUint16(anyClassPkt[len(anyClassPkt)-2:], ClassANY)
	anyResp, anyProbe, ok := srv.HandlePacket("198.51.100.78", anyClassPkt)
	if !ok || anyProbe == nil || anyProbe.RCode != "NOERROR" {
		t.Fatalf("ClassANY A query failed: ok=%v probe=%+v", ok, anyProbe)
	}
	if _, _, anyAns, err := ParseResponse(anyResp); err != nil || len(anyAns) != 1 || anyAns[0].Class != ClassIN {
		t.Fatalf("unexpected ClassANY A answer: err=%v ans=%+v", err, anyAns)
	}

	// 5. External domain ExfilLabel extraction (unmatched zone with oob marker & with valid token).
	_, extProbe1, ok := srv.HandlePacket("198.51.100.79", mustBuildQuery(t, 0x9005, "db-creds.oob.example.org", TypeA))
	if !ok || extProbe1 == nil || !extProbe1.IsCanary || extProbe1.ExfilLabel != "db-creds" {
		t.Fatalf("external oob ExfilLabel failed: %+v", extProbe1)
	}
	_, extProbe2, ok := srv.HandlePacket("198.51.100.79", mustBuildQuery(t, 0x9006, "exfil.zenith-pay.internal", TypeA))
	if !ok || extProbe2 == nil || !extProbe2.IsCanary || extProbe2.ExfilLabel != "" {
		t.Fatalf("bare exfil marker should have empty ExfilLabel: %+v", extProbe2)
	}
	validTok, _, err := scene.EncodeToken(w.TokenPrefix(), key, scene.ChannelEnv, 1, "fedcba987654", 9)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}
	_, extProbe3, ok := srv.HandlePacket("198.51.100.79", mustBuildQuery(t, 0x9007, "chunk9."+validTok+".external.tld", TypeA))
	if !ok || extProbe3 == nil || !extProbe3.TokenValid || extProbe3.ExfilLabel != "chunk9" {
		t.Fatalf("external valid-token ExfilLabel failed: %+v", extProbe3)
	}

	// 6. Concurrent HandlePacket race test across 16 goroutines.
	raceCfg := DefaultConfig()
	raceCfg.World = w
	raceCfg.SigningKey = key
	raceCfg.RatePerIPPerSec = MaxRatePerIPPerSec
	raceCfg.RateBurst = MaxRateBurst
	raceSrv := New(raceCfg)

	qPkts := [][]byte{
		mustBuildQuery(t, 0xA001, "api.zenith-pay.internal", TypeA),
		mustBuildQuery(t, 0xA002, "vault.zenith-pay.internal", TypeAAAA),
		mustBuildQuery(t, 0xA003, "sim-dns-c0."+validTok+".oast.zenith-pay.internal", TypeTXT),
		mustBuildQuery(t, 0xA004, "_redis._tcp.zenith-pay.internal", TypeSRV),
	}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := fmt.Sprintf("198.51.100.%d", 10+id)
			for i := 0; i < 64; i++ {
				resp, probe, respond := raceSrv.HandlePacket(ip, qPkts[(id+i)%len(qPkts)])
				if !respond || probe == nil || len(resp) > MaxResponseBytes {
					t.Errorf("goroutine %d iter %d unexpected drop/oversize", id, i)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

