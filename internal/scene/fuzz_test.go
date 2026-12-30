package scene

import (
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
)

func FuzzExtractRawToken(f *testing.F) {
	key := DeriveSigningKey(31337, []byte("fuzz-extract-secret-0123456789ab"))
	tok, _, err := EncodeToken("hlk", key, ChannelCloudMeta, 2, "0123456789ab", 42)
	if err != nil {
		f.Fatal(err)
	}
	jwtTok := FormatToken(TokenFormatJWT, tok, "app_sid", "svc-ops", "helios-ops.internal", 2, key)
	apiKey := FormatToken(TokenFormatAPIKey, tok, "app_sid", "svc-ops", "helios-ops.internal", 2, key)
	cookie := FormatToken(TokenFormatCookie, tok, "app_sid", "svc-ops", "helios-ops.internal", 2, key)

	f.Add("hlk", tok)
	f.Add("hlk", "Bearer "+tok)
	f.Add("hlk", apiKey)
	f.Add("hlk", jwtTok)
	f.Add("hlk", "Bearer "+jwtTok)
	f.Add("hlk", cookie)
	f.Add("hlk", "a=1; "+cookie+"; b=2")
	f.Add("hlk", `app_sid="`+jwtTok+`"`)
	f.Add("hlk", "")
	f.Add("", tok)
	f.Add("hlk", "not.a.jwt")
	f.Add("hlk", "..")
	f.Add("hlk", "a.b.c.d")
	f.Add("hlk", strings.Repeat("A", maxRawTokenBytes+32))

	f.Fuzz(func(t *testing.T, prefix, raw string) {
		got := ExtractRawToken(prefix, raw)
		if got != "" {
			if prefix == "" {
				t.Fatalf("extracted token %q with empty prefix", got)
			}
			if !strings.HasPrefix(got, prefix+"_") || len(got) != len(prefix)+1+tokenBodyChars {
				t.Fatalf("extracted malformed token %q for prefix %q", got, prefix)
			}
			if again := ExtractRawToken(prefix, got); again != got {
				t.Fatalf("ExtractRawToken not idempotent: %q -> %q", got, again)
			}
		}
		if validPrefix(prefix) {
			ew := NewStaticEpochWindow(prefix, key)
			_ = ExtractRawTokenWindow(ew, raw)
		}
	})
}

func FuzzVerifyAnyToken(f *testing.F) {
	key := DeriveSigningKey(31337, []byte("fuzz-verify-secret-0123456789abc"))
	tok, _, err := EncodeToken("hlk", key, ChannelK8sAPI, 3, "abcdef012345", 9)
	if err != nil {
		f.Fatal(err)
	}
	jwtTok := FormatToken(TokenFormatJWT, tok, "app_sid", "sa-controller", "helios-ops.internal", 3, key)
	apiKey := FormatToken(TokenFormatAPIKey, tok, "app_sid", "sa-controller", "helios-ops.internal", 3, key)
	cookie := FormatToken(TokenFormatCookie, tok, "app_sid", "sa-controller", "helios-ops.internal", 3, key)

	f.Add("hlk", tok)
	f.Add("hlk", "Bearer "+tok)
	f.Add("hlk", apiKey)
	f.Add("hlk", jwtTok)
	f.Add("hlk", "Bearer "+jwtTok)
	f.Add("hlk", cookie)
	f.Add("hlk", "sid="+apiKey+"; x=1")
	f.Add("hlk", "sid="+jwtTok)
	f.Add("hlk", "hlk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	f.Add("hlk", jwtTok[:len(jwtTok)-1]+"A")
	f.Add("other", tok)
	f.Add("", tok)
	f.Add("hlk", strings.Repeat("x", maxRawTokenBytes+10))

	f.Fuzz(func(t *testing.T, prefix, raw string) {
		cl, format, ok := VerifyAnyToken(prefix, key, raw)
		if ok {
			if prefix == "" {
				t.Fatal("verified token with empty prefix")
			}
			if cl.Version != TokenVersion {
				t.Fatalf("unexpected token version %d", cl.Version)
			}
			if ChannelName(cl.Channel) == "unknown" {
				t.Fatalf("verified unknown channel %d", cl.Channel)
			}
			if len(cl.CampaignID) != 12 {
				t.Fatalf("invalid campaign_id length: %q", cl.CampaignID)
			}
			if cl.TokenID != FormatTokenID(cl.CampaignID, cl.TokenSeq) {
				t.Fatalf("token_id mismatch: %q", cl.TokenID)
			}
			switch format {
			case TokenFormatBearer, TokenFormatJWT, TokenFormatAPIKey, TokenFormatCookie:
			default:
				t.Fatalf("unexpected token format %q", format)
			}
		}
		if validPrefix(prefix) {
			ew := DeriveEpochWindow(prefix, key, time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC), 5*time.Minute, 2)
			_, _, _, _ = VerifyAnyTokenWindow(ew, raw)
		}
	})
}

func FuzzCompileScenario(f *testing.F) {
	f.Add(config.Default)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"version":"v1","product":"P","org":"O","domain":"app.internal","server_header":"nginx","token_prefix":"app","seed":1,"deep_loop_depth":2,"regions":["us-east-1"],"tiers":["edge","core"],"services":[{"slug":"gw","name":"GW","owner":"ops","port":8080,"summary":"s"},{"slug":"db","name":"DB","owner":"ops","port":5432,"summary":"d"}],"lure_accounts":[{"username":"bot","role":"ops","scope":"read"}]}`))
	f.Add([]byte(`{"unknown":true}`))
	f.Add([]byte(`not json`))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, raw []byte) {
		w, err := Compile(raw)
		if err != nil {
			return
		}
		if w == nil || w.ID() == "" {
			t.Fatal("Compile returned nil world or empty ID without error")
		}
		if len(w.Services()) < 2 || len(w.Regions()) < 1 || len(w.Tiers()) < 2 {
			t.Fatalf("compiled world violates minimum bounds")
		}
		_ = w.Shard("0123456789ab", 0, 4)
		_ = w.CloudMeta("0123456789ab", 0, 4, time.Time{})
		_ = w.ProgressiveMeta("0123456789ab", 0, 1)
		_, _ = w.LookupCustomLure("/debug/config")
	})
}
