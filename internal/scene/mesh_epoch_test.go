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
