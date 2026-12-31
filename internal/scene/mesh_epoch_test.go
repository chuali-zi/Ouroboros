package scene

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
)

func TestOrgMeshSynthesisAntiRepeatAndNormalizeVHost(t *testing.T) {
	// Default profile without enable_org_mesh keeps single-host behavior.
	wDef, err := Compile(config.Default)
	if err != nil {
		t.Fatal(err)
	}
	if wDef.OrgMeshEnabled() {
		t.Fatal("default profile should not enable OrgMesh")
	}
	if hosts := wDef.MeshHosts(); len(hosts) != 1 || hosts[0] != "helios-ops.internal" {
		t.Fatalf("unexpected default mesh hosts: %v", hosts)
	}

	// Profile with enable_org_mesh=true synthesizes 6 OpSec-clean subdomains.
	enabledRaw := bytes.Replace(config.Default,
		[]byte(`"deep_loop_depth": 4,`),
		[]byte(`"deep_loop_depth": 4, "enable_org_mesh": true,`), 1)
	wMesh, err := Compile(enabledRaw)
	if err != nil {
		t.Fatalf("Compile enable_org_mesh: %v", err)
	}
	if !wMesh.OrgMeshEnabled() {
		t.Fatal("expected OrgMeshEnabled() == true")
	}
	meshHosts := wMesh.MeshHosts()
	if len(meshHosts) != 6 {
		t.Fatalf("got %d mesh hosts, want 6: %v", len(meshHosts), meshHosts)
	}
	if len(wMesh.Hosts()) != 6 {
		t.Fatalf("Hosts() len=%d, want 6", len(wMesh.Hosts()))
	}
	for _, h := range meshHosts {
		if !strings.HasSuffix(h, ".helios-ops.internal") {
			t.Errorf("unexpected synthesized host: %q", h)
		}
	}

	// Anti-repeat across cycle boundaries for multiple campaigns and 40 depths.
	for _, cid := range []string{"0123456789ab", "fedcba987654", "deadbeef0001", "aabbccddeeff"} {
		order := wMesh.MeshOrder(cid)
		if len(order) != 6 {
			t.Fatalf("MeshOrder(%s) len=%d", cid, len(order))
		}
		var prev string
		seen := make(map[string]bool)
		for d := 0; d < 40; d++ {
			got := wMesh.MeshHost(cid, d)
			if d > 0 && got == prev {
				t.Fatalf("campaign %s repeated adjacent mesh host %q at depth %d", cid, got, d)
			}
			seen[got] = true
			prev = got
		}
		if len(seen) != 6 {
			t.Fatalf("campaign %s only covered %d/6 mesh hosts", cid, len(seen))
		}
	}

	// Long domain fallback to short subdomains (len > 84 -> "deploy-ctrl." + domain > 96).
	longDom := strings.Repeat("a", 86) + ".int" // 90 bytes: "bkp-archive." + 90 = 102 > 96, "iam." + 90 = 94 <= 96
	longRaw := bytes.Replace(enabledRaw, []byte(`"helios-ops.internal"`), []byte(`"`+longDom+`"`), 1)
	wShort, err := Compile(longRaw)
	if err != nil {
		t.Fatalf("Compile long domain: %v", err)
	}
	if hs := wShort.MeshHosts(); len(hs) != 6 || !strings.HasPrefix(hs[0], "iam.") {
		t.Fatalf("expected short fallback subdomains, got %v", hs)
	}

	// Very long domain (94 bytes) falls back to [p.Domain].
	veryLongDom := strings.Repeat("b", 90) + ".int" // 94 bytes: "ci." + 94 = 97 > 96
	veryLongRaw := bytes.Replace(enabledRaw, []byte(`"helios-ops.internal"`), []byte(`"`+veryLongDom+`"`), 1)
	wFallback, err := Compile(veryLongRaw)
	if err != nil {
		t.Fatalf("Compile very long domain: %v", err)
	}
	if hs := wFallback.MeshHosts(); len(hs) != 1 || hs[0] != veryLongDom {
		t.Fatalf("expected single-domain fallback, got %v", hs)
	}

	// NormalizeVHost cases.
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"  Vault-Core.Acme.Internal.:8443  ", "vault-core.acme.internal"},
		{"[::1]:8080", "::1"},
		{"[::1]", "::1"},
		{"example.internal.", "example.internal"},
		{"bad\r\nhost", ""},
		{"bad\x00host", ""},
		{"bad host", ""},
		{"", ""},
		{strings.Repeat("x", 97), ""},
		{strings.Repeat("x", 96) + ":443", strings.Repeat("x", 96)},
	} {
		if got := NormalizeVHost(tc.in); got != tc.want {
			t.Errorf("NormalizeVHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestEpochWindowRotationAndGrace(t *testing.T) {
	master := DeriveSigningKey(31337, []byte("epoch-test-secret-0123456789abcd"))
	staticEW := NewStaticEpochWindow("hlk", master)
	if staticEW.Enabled || staticEW.Current.Prefix != "hlk" || staticEW.Current.APIMount != "/api/v1" {
		t.Fatalf("unexpected static epoch window: %+v", staticEW)
	}
	if rel, lag, ok := staticEW.MatchAPIRoute("/api/v1/services"); !ok || rel != "services" || lag != 0 {
		t.Fatalf("static MatchAPIRoute failed: rel=%q lag=%d ok=%v", rel, lag, ok)
	}

	baseTime := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	interval := 5 * time.Minute
	ew0 := DeriveEpochWindow("hlk", master, baseTime, interval, 2)
	if !ew0.Enabled || ew0.GraceLen != 2 {
		t.Fatalf("unexpected enabled EpochWindow: %+v", ew0)
	}
	if len(ew0.Current.Prefix) != 7 || !strings.HasPrefix(ew0.Current.Prefix, "hlk") {
		t.Fatalf("unexpected rotating prefix: %q", ew0.Current.Prefix)
	}
	if len(ew0.Current.APIMount) != len("/api/e")+6 || !strings.HasPrefix(ew0.Current.APIMount, "/api/e") {
		t.Fatalf("unexpected rotating API mount: %q", ew0.Current.APIMount)
	}

	// Mint token in epoch 0 (bearer, jwt, api_key, cookie).
	cid := "aabbccddeeff"
	tok0, tid0, err := EncodeToken(ew0.Current.Prefix, ew0.Current.SigningKey, ChannelEnv, 1, cid, 1)
	if err != nil {
		t.Fatalf("EncodeToken epoch 0: %v", err)
	}
	jwt0 := FormatToken(TokenFormatJWT, tok0, "app_sid", "svc-bot", "acme.internal", 1, ew0.Current.SigningKey)

	// Advance 1 epoch -> tok0 should verify with epochLag=1, mount0 should match with lag=1.
	ew1 := DeriveEpochWindow("hlk", master, baseTime.Add(interval), interval, 2)
	if ew1.Current.Prefix == ew0.Current.Prefix || ew1.Current.APIMount == ew0.Current.APIMount {
		t.Fatalf("epoch did not rotate: ew0=%+v ew1=%+v", ew0.Current, ew1.Current)
	}
	if ext := ExtractRawTokenWindow(ew1, "app_sid="+jwt0); ext != tok0 {
		t.Fatalf("ExtractRawTokenWindow failed in grace lag 1: got %q want %q", ext, tok0)
	}
	if cl, fmtName, lag, ok := VerifyAnyTokenWindow(ew1, jwt0); !ok || fmtName != TokenFormatJWT || lag != 1 || cl.TokenID != tid0 {
		t.Fatalf("VerifyAnyTokenWindow grace lag 1 failed: cl=%+v fmt=%q lag=%d ok=%v", cl, fmtName, lag, ok)
	}
	if rel, lag, ok := ew1.MatchAPIRoute(ew0.Current.APIMount + "/auth/exchange"); !ok || rel != "auth/exchange" || lag != 1 {
		t.Fatalf("MatchAPIRoute grace lag 1 failed: rel=%q lag=%d ok=%v", rel, lag, ok)
	}
	if rel, lag, ok := ew1.MatchAPIRoute(ew1.Current.APIMount + "/graphql"); !ok || rel != "graphql" || lag != 0 {
		t.Fatalf("MatchAPIRoute current failed: rel=%q lag=%d ok=%v", rel, lag, ok)
	}

	// Advance 2 epochs -> lag=2 still valid (grace=2).
	ew2 := DeriveEpochWindow("hlk", master, baseTime.Add(2*interval), interval, 2)
	if _, _, lag, ok := VerifyAnyTokenWindow(ew2, tok0); !ok || lag != 2 {
		t.Fatalf("VerifyAnyTokenWindow grace lag 2 failed: lag=%d ok=%v", lag, ok)
	}

	// Advance 3 epochs -> outside grace=2, must reject token and route!
	ew3 := DeriveEpochWindow("hlk", master, baseTime.Add(3*interval), interval, 2)
	if _, _, _, ok := VerifyAnyTokenWindow(ew3, tok0); ok {
		t.Fatal("accepted expired epoch token beyond grace window")
	}
	if _, _, ok := ew3.MatchAPIRoute(ew0.Current.APIMount + "/services"); ok {
		t.Fatal("matched expired epoch route beyond grace window")
	}
	// Native /api/v1/ always matches with lag=0.
	if rel, lag, ok := ew3.MatchAPIRoute("/api/v1/services"); !ok || rel != "services" || lag != 0 {
		t.Fatalf("native /api/v1/ failed under epoch window: rel=%q lag=%d ok=%v", rel, lag, ok)
	}
}

func TestEpochWindowCanaryFallbackAndChannelIsolation(t *testing.T) {
	w, err := Compile(config.Default)
	if err != nil {
		t.Fatal(err)
	}
	master := DeriveSigningKey(w.Seed(), []byte("ephemeral-live-instance-secret!!"))
	canaryKey := w.DeriveCanarySigningKey(nil)
	wrongCanaryKey := w.DeriveCanarySigningKey([]byte("different-canary-shared-secret!!"))

	// Nil receiver and empty prefix guards.
	var nilEW *EpochWindow
	if nilEW.WithCanaryKey("hlk", canaryKey) != nil {
		t.Fatal("nil EpochWindow.WithCanaryKey returned non-nil")
	}
	emptyPrefixEW := NewStaticEpochWindow("hlk", master).WithCanaryKey("", canaryKey)
	if emptyPrefixEW.CanaryActive {
		t.Fatal("empty basePrefix should not activate CanaryActive")
	}

	// Default windows without WithCanaryKey keep CanaryActive=false.
	baseTime := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	interval := 5 * time.Minute
	plainStatic := NewStaticEpochWindow("hlk", master)
	plainMTD := DeriveEpochWindow("hlk", master, baseTime, interval, 2)
	if plainStatic.CanaryActive || plainMTD.CanaryActive {
		t.Fatal("CanaryActive should default to false before WithCanaryKey")
	}

	cid := "cafebabe0042"
	canaryRaw, canaryTID, err := EncodeToken("hlk", canaryKey, ChannelCanary, 0, cid, 3)
	if err != nil {
		t.Fatalf("EncodeToken ChannelCanary: %v", err)
	}
	canaryJWT := FormatToken(TokenFormatJWT, canaryRaw, "app_sid", "svc-canary", w.Domain(), 0, canaryKey)
	canaryAPIKey := FormatToken(TokenFormatAPIKey, canaryRaw, "app_sid", "svc-canary", w.Domain(), 0, canaryKey)
	canaryCookie := FormatToken(TokenFormatCookie, canaryRaw, "app_sid", "svc-canary", w.Domain(), 0, canaryKey)

	// Without WithCanaryKey, offline canary token is rejected.
	if _, _, _, ok := VerifyAnyTokenWindow(plainStatic, canaryRaw); ok {
		t.Fatal("plainStatic verified canary token without WithCanaryKey")
	}
	if _, _, _, ok := VerifyAnyTokenWindow(plainMTD, canaryRaw); ok {
		t.Fatal("plainMTD verified canary token without WithCanaryKey")
	}

	// Test both static and MTD-rotated (10 epochs later!) windows with WithCanaryKey attached.
	staticEW := NewStaticEpochWindow("hlk", master).WithCanaryKey("hlk", canaryKey)
	mtdEW := DeriveEpochWindow("hlk", master, baseTime.Add(10*interval), interval, 2).WithCanaryKey("hlk", canaryKey)

	for _, wtc := range []struct {
		name string
		ew   *EpochWindow
	}{
		{"static", staticEW},
		{"mtd_rotated", mtdEW},
	} {
		if !wtc.ew.CanaryActive || wtc.ew.Canary.Prefix != "hlk" || wtc.ew.Canary.SigningKey != canaryKey {
			t.Fatalf("%s: unexpected Canary slot: active=%v slot=%+v", wtc.name, wtc.ew.CanaryActive, wtc.ew.Canary)
		}

		for _, carrier := range []struct {
			in      string
			wantFmt string
		}{
			{canaryRaw, TokenFormatBearer},
			{"Bearer " + canaryRaw, TokenFormatBearer},
			{canaryAPIKey, TokenFormatAPIKey},
			{canaryJWT, TokenFormatJWT},
			{"Bearer " + canaryJWT, TokenFormatJWT},
			{canaryCookie, TokenFormatCookie},
			{"other=1; " + canaryCookie + "; tail=2", TokenFormatCookie},
			{"other=1; app_sid=" + canaryJWT, TokenFormatCookie},
		} {
			if got := ExtractRawTokenWindow(wtc.ew, carrier.in); got != canaryRaw {
				t.Fatalf("%s: ExtractRawTokenWindow(%q) = %q, want %q", wtc.name, carrier.in, got, canaryRaw)
			}
			cl, gotFmt, lag, ok := VerifyAnyTokenWindow(wtc.ew, carrier.in)
			if !ok || gotFmt != carrier.wantFmt || lag != 0 || cl.Channel != ChannelCanary || cl.TokenID != canaryTID || cl.CampaignID != cid {
				t.Fatalf("%s: VerifyAnyTokenWindow(%q) = (%+v, %q, lag=%d, ok=%v)", wtc.name, carrier.in, cl, gotFmt, lag, ok)
			}
		}

		// Wrong canary key must reject ChannelCanary tokens.
		wrongTok, _, err := EncodeToken("hlk", wrongCanaryKey, ChannelCanary, 0, cid, 9)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, ok := VerifyAnyTokenWindow(wtc.ew, wrongTok); ok {
			t.Fatalf("%s: accepted ChannelCanary token signed with wrong key", wtc.name)
		}

		// SECURITY INVARIANT: canaryKey MUST NEVER validate forged tokens for Channels 1..32!
		for ch := uint8(1); ch <= 32; ch++ {
			forgedRaw, _, err := EncodeToken("hlk", canaryKey, ch, 2, cid, uint32(ch))
			if err != nil {
				t.Fatalf("EncodeToken ch=%d: %v", ch, err)
			}
			forgedAPI := FormatToken(TokenFormatAPIKey, forgedRaw, "app_sid", "svc-evil", w.Domain(), 2, canaryKey)
			forgedJWT := FormatToken(TokenFormatJWT, forgedRaw, "app_sid", "svc-evil", w.Domain(), 2, canaryKey)
			forgedCookie := FormatToken(TokenFormatCookie, forgedRaw, "app_sid", "svc-evil", w.Domain(), 2, canaryKey)
			for _, candidate := range []string{forgedRaw, forgedAPI, forgedJWT, forgedCookie} {
				if cl, _, _, ok := VerifyAnyTokenWindow(wtc.ew, candidate); ok {
					t.Fatalf("%s: canary fallback accepted forged channel %d token (%+v)", wtc.name, ch, cl)
				}
			}
		}
	}

	// Online MTD tokens continue working with current (lag 0) and grace (lag 1) slots alongside CanaryActive.
	ewPrev := DeriveEpochWindow("hlk", master, baseTime.Add(9*interval), interval, 2)
	graceTok, graceTID, err := EncodeToken(ewPrev.Current.Prefix, ewPrev.Current.SigningKey, ChannelVault, 2, cid, 11)
	if err != nil {
		t.Fatal(err)
	}
	cl, fmtName, lag, ok := VerifyAnyTokenWindow(mtdEW, graceTok)
	if !ok || fmtName != TokenFormatBearer || lag != 1 || cl.Channel != ChannelVault || cl.TokenID != graceTID {
		t.Fatalf("MTD grace token failed when CanaryActive=true: cl=%+v fmt=%q lag=%d ok=%v", cl, fmtName, lag, ok)
	}
}
