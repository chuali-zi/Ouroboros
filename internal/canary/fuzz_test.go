package canary

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// FuzzCanaryGenerate (Fuzz #33) fuzzes canary format selection, campaign labels,
// callback base URLs, DNS zones, and explicit HMAC keys against both clean and
// injection-heavy scenario profiles.
func FuzzCanaryGenerate(f *testing.F) {
	f.Add("all", "canary-plant", "", "", []byte(nil))
	f.Add("env,kubeconfig,svg", "q4-audit", "https://sensor.kestrel.internal:8443/trap/", "oob.kestrel.internal", []byte("0123456789abcdef0123456789abcdef"))
	f.Add("aws,docker,terraform,ssh_config", "ops\" \\\r\n[evil]\n${var.x} %{if true} <script>alert(1)</script> onload=1 javascript:x", "http://127.0.0.1:8080", "corp.internal", []byte(nil))
	f.Add("svg", "jjavascript:avascript:alert(1) oonload=nload=x <foreignObject><!DOCTYPE svg>", "javascript:alert(1)", "bad host", []byte("short"))
	f.Add("terraform", "$$${nested} %%%{dir} \"quote\" \\slash\\", "https://user:pass@evil.internal", "zone.example.com", bytes.Repeat([]byte("k"), 64))
	f.Add("bad-format", "", "", "", []byte(nil))
	f.Add("", "\x00\x01\r\n", "https://example.com?q=1", "", []byte(nil))

	cleanWorld, err := scene.Compile([]byte(customProfileJSON))
	if err != nil {
		f.Fatalf("compile customProfileJSON: %v", err)
	}
	advWorld, err := scene.Compile([]byte(adversarialProfileJSON))
	if err != nil {
		f.Fatalf("compile adversarialProfileJSON: %v", err)
	}
	worlds := []*scene.World{cleanWorld, advWorld}

	f.Fuzz(func(t *testing.T, formatSpec, campaignLabel, baseURL, dnsZone string, explicitKey []byte) {
		formats, parseErr := ParseFormats(formatSpec)
		if parseErr != nil {
			// Verify Generate also rejects raw invalid format slice when non-empty.
			if strings.TrimSpace(formatSpec) != "" {
				if _, err := Generate(cleanWorld, Options{Formats: strings.Split(formatSpec, ",")}); err == nil {
					t.Fatalf("Generate accepted invalid formatSpec %q", formatSpec)
				}
			}
			return
		}

		for _, w := range worlds {
			keySnap := append([]byte(nil), explicitKey...)
			pack, err := Generate(w, Options{
				Formats:       formats,
				CampaignLabel: campaignLabel,
				BaseURL:       baseURL,
				DNSZone:       dnsZone,
				ExplicitKey:   explicitKey,
			})
			if !bytes.Equal(explicitKey, keySnap) {
				t.Fatal("Generate mutated caller ExplicitKey")
			}
			if err != nil {
				continue
			}

			if len(pack.Artifacts) == 0 || len(pack.Artifacts) != len(pack.Manifest.Artifacts) {
				t.Fatalf("artifact/manifest count mismatch: %d vs %d", len(pack.Artifacts), len(pack.Manifest.Artifacts))
			}

			// Valid manifest JSON and zero explicit key leakage.
			var decoded Manifest
			if err := json.Unmarshal(pack.ManifestJSON, &decoded); err != nil {
				t.Fatalf("invalid ManifestJSON: %v", err)
			}
			if len(explicitKey) >= MinKeyBytes && bytes.Contains(pack.ManifestJSON, explicitKey) {
				t.Fatal("ExplicitKey leaked into ManifestJSON")
			}

			// Verify every minted token under a rotated MTD EpochWindow.
			canaryKey := w.DeriveCanarySigningKey(explicitKey)
			runtimeMaster := scene.DeriveSigningKey(w.Seed(), []byte("fuzz-runtime-secret-32-bytes!!!!"))
			ew := scene.DeriveEpochWindow(w.TokenPrefix(), runtimeMaster, time.Unix(1767225600, 0), 5*time.Minute, 2).
				WithCanaryKey(w.TokenPrefix(), canaryKey)

			for _, art := range pack.Artifacts {
				if len(explicitKey) >= MinKeyBytes && bytes.Contains(art.Content, explicitKey) {
					t.Fatalf("ExplicitKey leaked into %s artifact", art.Entry.Format)
				}
				cl, _, lag, ok := scene.VerifyAnyTokenWindow(ew, art.RawToken)
				if !ok || cl.Channel != scene.ChannelCanary || cl.TokenSeq != art.Entry.TokenSeq || cl.TokenID != art.Entry.TokenID || lag != 0 {
					t.Fatalf("%s raw token failed MTD verification: ok=%v cl=%+v lag=%d", art.Entry.Format, ok, cl, lag)
				}
				if _, _, _, ok := scene.VerifyAnyTokenWindow(ew, art.APIKey); !ok {
					t.Fatalf("%s APIKey failed MTD verification", art.Entry.Format)
				}
				if _, _, _, ok := scene.VerifyAnyTokenWindow(ew, art.JWTToken); !ok {
					t.Fatalf("%s JWTToken failed MTD verification", art.Entry.Format)
				}

				switch art.Entry.Format {
				case FormatKubeconfig:
					_ = validateKubeconfigYAML(t, art.Content)
				case FormatAWS:
					secs := parseStrictINI(t, art.Content)
					if len(secs) != 2 {
						t.Fatalf("aws INI expected 2 sections, got %d", len(secs))
					}
				case FormatDocker:
					var ddoc dockerConfigDoc
					if err := json.Unmarshal(art.Content, &ddoc); err != nil {
						t.Fatalf("invalid docker JSON: %v", err)
					}
				case FormatTerraform:
					_ = parseStrictTFVars(t, art.Content)
					assertNoUnescapedHCLInterpolation(t, string(art.Content))
				case FormatSSHConfig:
					_ = validateSSHConfig(t, art.Content)
				case FormatSVG:
					_, _ = validateSVGArtifact(t, art.Content)
				}
			}
		}
	})
}
