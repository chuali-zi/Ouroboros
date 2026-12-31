package canary

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

var opsecForbiddenTerms = []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"}

const customProfileJSON = `{
  "version": "kestrel-v2",
  "product": "Kestrel Bank Ops",
  "org": "Kestrel Financial Group",
  "domain": "core.kestrel.internal",
  "server_header": "nginx/1.26.2",
  "token_prefix": "ksk",
  "cookie_name": "ksk_sess",
  "seed": 778899,
  "deep_loop_depth": 4,
  "regions": ["us-east-va", "eu-west-ie"],
  "tiers": ["edge-ingress", "vault-core", "ledger-prod"],
  "services": [
    {
      "slug": "clearing-api",
      "name": "Clearing Settlement API",
      "owner": "payments-core",
      "port": 8443,
      "summary": "Handles real-time interbank settlement instructions."
    },
    {
      "slug": "kms-broker",
      "name": "KMS Wrapping Broker",
      "owner": "crypto-infra",
      "port": 8200,
      "summary": "Issues wrapped envelope keys for ledger storage."
    }
  ],
  "lure_accounts": [
    {
      "username": "svc-clearing-bot",
      "role": "ci-deployer",
      "scope": "read:services write:releases"
    },
    {
      "username": "finops-auditor",
      "role": "sre-readonly",
      "scope": "read:services read:backups"
    }
  ]
}`

const adversarialProfileJSON = `{
  "version": "acme-v1",
  "product": "Acme \"Quoted\" ${env.prod} %{if true} & Co",
  "org": "Acme \\Ops: [admin] & Partners",
  "domain": "ops.acme-test.internal",
  "server_header": "envoy/1.31.0",
  "token_prefix": "acm",
  "cookie_name": "acm_sid",
  "seed": 51501,
  "deep_loop_depth": 3,
  "regions": ["us-west-2"],
  "tiers": ["app-edge", "vault-core"],
  "services": [
    {
      "slug": "edge-gw",
      "name": "Edge \"GW\" ${x} & API",
      "owner": "net-ops",
      "port": 8443,
      "summary": "Primary edge gateway."
    },
    {
      "slug": "vault-svc",
      "name": "Vault %{dir} & KMS",
      "owner": "sec-ops",
      "port": 8200,
      "summary": "Secrets broker."
    }
  ],
  "lure_accounts": [
    {
      "username": "svc-acme-ci",
      "role": "deployer",
      "scope": "read:all"
    }
  ]
}`

func mustCompileWorld(t *testing.T, raw []byte) *scene.World {
	t.Helper()
	w, err := scene.Compile(raw)
	if err != nil {
		t.Fatalf("scene.Compile: %v", err)
	}
	return w
}

func loadDefaultWorld(t *testing.T) *scene.World {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "config", "default.json"))
	if err != nil {
		t.Fatalf("read default.json: %v", err)
	}
	return mustCompileWorld(t, raw)
}

func TestGenerateAllAndSingleFormatByteIdentical(t *testing.T) {
	w := mustCompileWorld(t, []byte(customProfileJSON))
	opts := Options{
		CampaignLabel: "q4-workstation-seed",
		BaseURL:       "https://sensor.kestrel.internal:8443/trap/",
		DNSZone:       "oob.kestrel.internal",
	}

	allPack, err := Generate(w, opts)
	if err != nil {
		t.Fatalf("Generate(all): %v", err)
	}
	if len(allPack.Artifacts) != 7 || len(allPack.Manifest.Artifacts) != 7 {
		t.Fatalf("want 7 artifacts, got %d/%d", len(allPack.Artifacts), len(allPack.Manifest.Artifacts))
	}
	if Version != "v7.0.0" {
		t.Fatalf("Version=%q, want v7.0.0", Version)
	}
	if allPack.Manifest.SchemaVersion != SchemaVersion || allPack.Manifest.Version != Version {
		t.Fatalf("unexpected manifest schema/version: %+v", allPack.Manifest)
	}
	if allPack.Manifest.ChannelID != scene.ChannelCanary || allPack.Manifest.Channel != "canary" {
		t.Fatalf("unexpected manifest channel: %d %q", allPack.Manifest.ChannelID, allPack.Manifest.Channel)
	}
	if allPack.Manifest.KeyMode != KeyModeScenarioDerived {
		t.Fatalf("KeyMode=%q want %q", allPack.Manifest.KeyMode, KeyModeScenarioDerived)
	}
	if allPack.Manifest.BaseURL != "https://sensor.kestrel.internal:8443/trap" {
		t.Fatalf("BaseURL=%q, expected trailing slash normalized", allPack.Manifest.BaseURL)
	}
	if allPack.Manifest.DNSZone != "oob.kestrel.internal" {
		t.Fatalf("DNSZone=%q", allPack.Manifest.DNSZone)
	}

	expectedFilenames := map[string]struct {
		seq  uint32
		file string
	}{
		FormatEnv:        {1, ".env.production"},
		FormatKubeconfig: {2, "kubeconfig.yaml"},
		FormatAWS:        {3, "aws_credentials"},
		FormatDocker:     {4, "docker_config.json"},
		FormatTerraform:  {5, "terraform.tfvars"},
		FormatSSHConfig:  {6, "ssh_config"},
		FormatSVG:        {7, "architecture-canary.svg"},
	}

	// Each single-format generation MUST match the corresponding slot in `all` byte-for-byte.
	for i, format := range SupportedFormats() {
		want := expectedFilenames[format]
		allArt := allPack.Artifacts[i]
		if allArt.Entry.Format != format || allArt.Entry.TokenSeq != want.seq || allArt.Entry.Filename != want.file {
			t.Fatalf("slot %d mismatch: got %+v, want format=%s seq=%d file=%s", i, allArt.Entry, format, want.seq, want.file)
		}

		singleOpts := opts
		singleOpts.Formats = []string{format}
		singlePack, err := Generate(w, singleOpts)
		if err != nil {
			t.Fatalf("Generate(%s): %v", format, err)
		}
		if len(singlePack.Artifacts) != 1 {
			t.Fatalf("Generate(%s) returned %d artifacts", format, len(singlePack.Artifacts))
		}
		got := singlePack.Artifacts[0]
		if !bytes.Equal(got.Content, allArt.Content) {
			t.Fatalf("format %s bytes differ between single-format and all", format)
		}
		if got.Entry != allArt.Entry {
			t.Fatalf("format %s entry differs: single=%+v all=%+v", format, got.Entry, allArt.Entry)
		}
		if got.RawToken != allArt.RawToken || got.APIKey != allArt.APIKey || got.JWTToken != allArt.JWTToken || got.OOBHost != allArt.OOBHost {
			t.Fatalf("format %s token bundle differs between single and all", format)
		}
	}

	// Order independence for multi-format selection.
	p1, err := Generate(w, Options{Formats: []string{FormatSVG, FormatEnv, FormatDocker}})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := Generate(w, Options{Formats: []string{FormatDocker, FormatSVG, FormatEnv, FormatEnv}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p1.ManifestJSON, p2.ManifestJSON) {
		t.Fatalf("format order/dedup produced different manifest JSON")
	}
	if len(p1.Artifacts) != 3 || p1.Artifacts[0].Entry.Format != FormatEnv || p1.Artifacts[1].Entry.Format != FormatDocker || p1.Artifacts[2].Entry.Format != FormatSVG {
		t.Fatalf("expected canonical slot ordering [env docker svg], got %+v", p1.Manifest.Artifacts)
	}
}

func TestAllSevenFormatsStructureAndTokenVerification(t *testing.T) {
	w := mustCompileWorld(t, []byte(customProfileJSON))
	pack, err := Generate(w, Options{
		CampaignLabel: "ci-runner-audit",
		BaseURL:       "https://trap.kestrel.internal:9443",
		DNSZone:       "tel.kestrel.internal",
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	// Build BOTH static and rotated MTD EpochWindows with WithCanaryKey.
	canaryKey := w.DeriveCanarySigningKey(nil)
	runtimeMaster := scene.DeriveSigningKey(w.Seed(), []byte("ephemeral-runtime-secret-32bytes"))
	staticEW := scene.NewStaticEpochWindow(w.TokenPrefix(), runtimeMaster).WithCanaryKey(w.TokenPrefix(), canaryKey)
	mtdTime := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC).Add(12 * 5 * time.Minute)
	mtdEW := scene.DeriveEpochWindow(w.TokenPrefix(), runtimeMaster, mtdTime, 5*time.Minute, 2).WithCanaryKey(w.TokenPrefix(), canaryKey)

	verifyCarrier := func(t *testing.T, label, candidate string, wantSeq uint32, wantTID string) {
		t.Helper()
		for _, tc := range []struct {
			name string
			ew   *scene.EpochWindow
		}{
			{"static", staticEW},
			{"mtd", mtdEW},
		} {
			cl, _, lag, ok := scene.VerifyAnyTokenWindow(tc.ew, candidate)
			if !ok {
				t.Fatalf("%s (%s): VerifyAnyTokenWindow rejected %q", label, tc.name, candidate)
			}
			if cl.Channel != scene.ChannelCanary || cl.TokenSeq != wantSeq || cl.TokenID != wantTID || cl.CampaignID != pack.Manifest.CampaignID || lag != 0 {
				t.Fatalf("%s (%s): unexpected claims=%+v lag=%d", label, tc.name, cl, lag)
			}
		}
	}

	// Verify every artifact's SHA256, SizeBytes, and minted carriers.
	for _, art := range pack.Artifacts {
		sum := sha256.Sum256(art.Content)
		if got := hex.EncodeToString(sum[:]); got != art.Entry.SHA256 {
			t.Fatalf("%s sha256 mismatch: got %s want %s", art.Entry.Format, got, art.Entry.SHA256)
		}
		if len(art.Content) != art.Entry.SizeBytes {
			t.Fatalf("%s size mismatch: got %d want %d", art.Entry.Format, len(art.Content), art.Entry.SizeBytes)
		}
		verifyCarrier(t, art.Entry.Format+".raw", art.RawToken, art.Entry.TokenSeq, art.Entry.TokenID)
		verifyCarrier(t, art.Entry.Format+".api_key", art.APIKey, art.Entry.TokenSeq, art.Entry.TokenID)
		verifyCarrier(t, art.Entry.Format+".jwt", art.JWTToken, art.Entry.TokenSeq, art.Entry.TokenID)
		if ext := scene.ExtractRawTokenWindow(mtdEW, "ksk_sess="+art.RawToken); ext != art.RawToken {
			t.Fatalf("%s: ExtractRawTokenWindow under MTD got %q want %q", art.Entry.Format, ext, art.RawToken)
		}
	}

	// 1. env -> .env.production
	envArt, ok := pack.ArtifactByFormat(FormatEnv)
	if !ok {
		t.Fatal("missing env artifact")
	}
	envMap := parseEnvFile(t, envArt.Content)
	verifyCarrier(t, "env.bootstrap", envMap["CORE_BOOTSTRAP_TOKEN"], 1, envArt.Entry.TokenID)
	verifyCarrier(t, "env.api_key", envMap["CORE_API_KEY"], 1, envArt.Entry.TokenID)
	verifyCarrier(t, "env.jwt", envMap["CORE_SESSION_JWT"], 1, envArt.Entry.TokenID)
	verifyCarrier(t, "env.cookie", envMap["CORE_SESSION_COOKIE"], 1, envArt.Entry.TokenID)
	verifyCarrier(t, "env.vault", envMap["VAULT_TOKEN"], 1, envArt.Entry.TokenID)
	if !strings.Contains(envMap["DATABASE_URL"], ":"+envArt.RawToken+"@pg.core.kestrel.internal:5432/") {
		t.Fatalf("unexpected DATABASE_URL: %q", envMap["DATABASE_URL"])
	}
	if !strings.HasSuffix(envMap["OOB_TELEMETRY_HOST"], ".oast.tel.kestrel.internal") {
		t.Fatalf("unexpected OOB_TELEMETRY_HOST: %q", envMap["OOB_TELEMETRY_HOST"])
	}
	if envMap["OOB_CALLBACK_URL"] != "https://trap.kestrel.internal:9443/api/v1/services" {
		t.Fatalf("unexpected OOB_CALLBACK_URL: %q", envMap["OOB_CALLBACK_URL"])
	}

	// 2. kubeconfig -> kubeconfig.yaml
	kubeArt, _ := pack.ArtifactByFormat(FormatKubeconfig)
	kubeTok := validateKubeconfigYAML(t, kubeArt.Content)
	verifyCarrier(t, "kubeconfig.token", kubeTok, 2, kubeArt.Entry.TokenID)

	// 3. aws -> aws_credentials
	awsArt, _ := pack.ArtifactByFormat(FormatAWS)
	awsSections := parseStrictINI(t, awsArt.Content)
	if len(awsSections) != 2 {
		t.Fatalf("expected 2 INI sections, got %d: %+v", len(awsSections), awsSections)
	}
	defSec := awsSections["default"]
	roSec := awsSections["prod-readonly"]
	wantAKID := w.CloudAccessKeyID(pack.Manifest.CampaignID)
	if defSec["aws_access_key_id"] != wantAKID || roSec["aws_access_key_id"] != wantAKID {
		t.Fatalf("aws_access_key_id mismatch: def=%q ro=%q want=%q", defSec["aws_access_key_id"], roSec["aws_access_key_id"], wantAKID)
	}
	verifyCarrier(t, "aws.default.secret", defSec["aws_secret_access_key"], 3, awsArt.Entry.TokenID)
	verifyCarrier(t, "aws.default.jwt", defSec["aws_session_token"], 3, awsArt.Entry.TokenID)
	verifyCarrier(t, "aws.ro.secret", roSec["aws_secret_access_key"], 3, awsArt.Entry.TokenID)
	verifyCarrier(t, "aws.ro.jwt", roSec["aws_session_token"], 3, awsArt.Entry.TokenID)

	// 4. docker -> docker_config.json
	dockerArt, _ := pack.ArtifactByFormat(FormatDocker)
	var ddoc dockerConfigDoc
	if err := json.Unmarshal(dockerArt.Content, &ddoc); err != nil {
		t.Fatalf("docker_config.json invalid JSON: %v", err)
	}
	regEntry, exists := ddoc.Auths["registry.core.kestrel.internal"]
	if !exists {
		t.Fatalf("docker auths missing registry.core.kestrel.internal: %+v", ddoc.Auths)
	}
	decodedAuth, err := base64.StdEncoding.DecodeString(regEntry.Auth)
	if err != nil {
		t.Fatalf("decode docker basic auth: %v", err)
	}
	user, pass, hasColon := strings.Cut(string(decodedAuth), ":")
	if !hasColon || user != "svc-clearing-bot" {
		t.Fatalf("unexpected docker basic auth %q", string(decodedAuth))
	}
	verifyCarrier(t, "docker.basic", pass, 4, dockerArt.Entry.TokenID)
	verifyCarrier(t, "docker.jwt", regEntry.IdentityToken, 4, dockerArt.Entry.TokenID)
	verifyCarrier(t, "docker.header", ddoc.HttpHeaders["X-API-Key"], 4, dockerArt.Entry.TokenID)

	// 5. terraform -> terraform.tfvars
	tfArt, _ := pack.ArtifactByFormat(FormatTerraform)
	tfVars := parseStrictTFVars(t, tfArt.Content)
	verifyCarrier(t, "terraform.api_token", tfVars["api_token"], 5, tfArt.Entry.TokenID)
	verifyCarrier(t, "terraform.api_key", tfVars["api_key"], 5, tfArt.Entry.TokenID)
	verifyCarrier(t, "terraform.vault_token", tfVars["vault_token"], 5, tfArt.Entry.TokenID)

	// 6. ssh_config -> ssh_config
	sshArt, _ := pack.ArtifactByFormat(FormatSSHConfig)
	sshEnvs := validateSSHConfig(t, sshArt.Content)
	if len(sshEnvs) != 2 {
		t.Fatalf("expected 2 SetEnv entries in ssh_config, got %+v", sshEnvs)
	}
	verifyCarrier(t, "ssh.token", sshEnvs["CORE_API_TOKEN"], 6, sshArt.Entry.TokenID)
	verifyCarrier(t, "ssh.apikey", sshEnvs["CORE_API_KEY"], 6, sshArt.Entry.TokenID)

	// 7. svg -> architecture-canary.svg
	svgArt, _ := pack.ArtifactByFormat(FormatSVG)
	svgRaw, svgAPI := validateSVGArtifact(t, svgArt.Content)
	verifyCarrier(t, "svg.bootstrap", svgRaw, 7, svgArt.Entry.TokenID)
	verifyCarrier(t, "svg.apikey", svgAPI, 7, svgArt.Entry.TokenID)
}

func TestExplicitHMACKeyIsolationAndNoMutation(t *testing.T) {
	w := loadDefaultWorld(t)
	origKey := []byte("canary-explicit-shared-hmac-secret-key-0123456789")
	keyCopy := append([]byte(nil), origKey...)

	explicitPack, err := Generate(w, Options{
		CampaignLabel: "prod-bastion",
		ExplicitKey:   keyCopy,
	})
	if err != nil {
		t.Fatalf("Generate explicit: %v", err)
	}
	if !bytes.Equal(keyCopy, origKey) {
		t.Fatal("Generate mutated caller ExplicitKey slice")
	}
	if explicitPack.Manifest.KeyMode != KeyModeExplicitHMAC {
		t.Fatalf("KeyMode=%q want %q", explicitPack.Manifest.KeyMode, KeyModeExplicitHMAC)
	}

	defaultPack, err := Generate(w, Options{CampaignLabel: "prod-bastion"})
	if err != nil {
		t.Fatalf("Generate default: %v", err)
	}
	if explicitPack.Manifest.CampaignID != defaultPack.Manifest.CampaignID {
		t.Fatalf("CampaignID should not depend on ExplicitKey: %q vs %q", explicitPack.Manifest.CampaignID, defaultPack.Manifest.CampaignID)
	}

	// Ensure explicit key material NEVER leaks into ManifestJSON or any artifact bytes.
	if bytes.Contains(explicitPack.ManifestJSON, origKey) {
		t.Fatal("ExplicitKey leaked into ManifestJSON")
	}
	for _, art := range explicitPack.Artifacts {
		if bytes.Contains(art.Content, origKey) {
			t.Fatalf("ExplicitKey leaked into %s artifact", art.Entry.Format)
		}
	}

	// Domain isolation checks with EpochWindow.
	explicitKey32 := w.DeriveCanarySigningKey(origKey)
	defaultKey32 := w.DeriveCanarySigningKey(nil)
	wrongKey32 := w.DeriveCanarySigningKey([]byte("wrong-explicit-shared-hmac-secret-key-9876543210"))
	runtimeMaster := scene.DeriveSigningKey(w.Seed(), []byte("runtime-instance-secret-32-bytes"))

	ewExplicit := scene.NewStaticEpochWindow(w.TokenPrefix(), runtimeMaster).WithCanaryKey(w.TokenPrefix(), explicitKey32)
	ewDefault := scene.NewStaticEpochWindow(w.TokenPrefix(), runtimeMaster).WithCanaryKey(w.TokenPrefix(), defaultKey32)
	ewWrong := scene.NewStaticEpochWindow(w.TokenPrefix(), runtimeMaster).WithCanaryKey(w.TokenPrefix(), wrongKey32)

	for _, art := range explicitPack.Artifacts {
		if _, _, _, ok := scene.VerifyAnyTokenWindow(ewExplicit, art.RawToken); !ok {
			t.Fatalf("%s explicit token failed verification against matching explicit key", art.Entry.Format)
		}
		if _, _, _, ok := scene.VerifyAnyTokenWindow(ewDefault, art.RawToken); ok {
			t.Fatalf("%s explicit token unexpectedly verified against scenario_derived key", art.Entry.Format)
		}
		if _, _, _, ok := scene.VerifyAnyTokenWindow(ewWrong, art.RawToken); ok {
			t.Fatalf("%s explicit token unexpectedly verified against wrong explicit key", art.Entry.Format)
		}
	}
	for _, art := range defaultPack.Artifacts {
		if _, _, _, ok := scene.VerifyAnyTokenWindow(ewDefault, art.RawToken); !ok {
			t.Fatalf("%s default token failed verification against scenario_derived key", art.Entry.Format)
		}
		if _, _, _, ok := scene.VerifyAnyTokenWindow(ewExplicit, art.RawToken); ok {
			t.Fatalf("%s default token unexpectedly verified against explicit key", art.Entry.Format)
		}
	}
}

func TestOpSecZeroLeakCustomProfiles(t *testing.T) {
	worlds := []struct {
		name string
		w    *scene.World
	}{
		{"inline-kestrel", mustCompileWorld(t, []byte(customProfileJSON))},
	}

	presetsDir := filepath.Join("..", "..", "config", "presets")
	entries, err := os.ReadDir(presetsDir)
	if err != nil {
		t.Fatalf("read presets dir: %v", err)
	}
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(presetsDir, ent.Name()))
		if err != nil {
			t.Fatalf("read preset %s: %v", ent.Name(), err)
		}
		worlds = append(worlds, struct {
			name string
			w    *scene.World
		}{ent.Name(), mustCompileWorld(t, raw)})
	}

	for _, tc := range worlds {
		t.Run(tc.name, func(t *testing.T) {
			pack, err := Generate(tc.w, Options{})
			if err != nil {
				t.Fatalf("Generate(%s): %v", tc.name, err)
			}
			for _, art := range pack.Artifacts {
				lower := strings.ToLower(string(art.Content))
				for _, term := range opsecForbiddenTerms {
					if strings.Contains(lower, term) {
						t.Fatalf("profile %s format %s leaked OpSec forbidden term %q:\n%s",
							tc.name, art.Entry.Format, term, string(art.Content))
					}
				}
			}
		})
	}
}

func TestInjectionEscapingDefenseAcrossAllFormats(t *testing.T) {
	w := mustCompileWorld(t, []byte(adversarialProfileJSON))
	vectors := []struct {
		name  string
		label string
	}{
		{
			name:  "ini-yaml-hcl-ssh-shell",
			label: "ops\" \\\r\n[injected]\r\nProxyCommand id\n${file(\"/etc/passwd\")} %{if true} $(whoami)",
		},
		{
			name:  "svg-xss-nested",
			label: "<script>alert(1)</script> onload=evil() jjavascript:avascript:x <foreignObject><!DOCTYPE svg>",
		},
		{
			name:  "hcl-double-dollar-and-controls",
			label: "$$${nested} %%%{dir} \x00\x07\x1b \"end\" \\",
		},
	}

	for _, tc := range vectors {
		t.Run(tc.name, func(t *testing.T) {
			pack, err := Generate(w, Options{
				CampaignLabel: tc.label,
				BaseURL:       "https://trap.acme-test.internal:8443/v2",
				DNSZone:       "oob.acme-test.internal",
			})
			if err != nil {
				t.Fatalf("Generate with adversarial label %q: %v", tc.label, err)
			}

			// 1. env: no injected newline lines, shell metachars escaped in quoted values.
			envArt, _ := pack.ArtifactByFormat(FormatEnv)
			envMap := parseEnvFile(t, envArt.Content)
			if _, injected := envMap["ProxyCommand"]; injected {
				t.Fatal("env allowed injected line")
			}
			if strings.Contains(string(envArt.Content), "\r") {
				t.Fatal("env contains CR")
			}
			if tc.name == "ini-yaml-hcl-ssh-shell" {
				if !strings.Contains(string(envArt.Content), `\$(whoami)`) || !strings.Contains(string(envArt.Content), `\${file(\"`) {
					t.Fatalf("env did not escape shell metachars:\n%s", string(envArt.Content))
				}
			}

			// 2. kubeconfig: valid YAML, no injected top-level keys or raw quotes.
			kubeArt, _ := pack.ArtifactByFormat(FormatKubeconfig)
			_ = validateKubeconfigYAML(t, kubeArt.Content)
			if strings.Contains(string(kubeArt.Content), "\nProxyCommand") || strings.Contains(string(kubeArt.Content), "\r") {
				t.Fatalf("kubeconfig leaked injected newline/CR:\n%s", string(kubeArt.Content))
			}

			// 3. aws: strictly 2 INI sections ([default], [prod-readonly]), zero CR or control chars.
			awsArt, _ := pack.ArtifactByFormat(FormatAWS)
			sections := parseStrictINI(t, awsArt.Content)
			if len(sections) != 2 {
				t.Fatalf("aws INI injection succeeded: sections=%v", sections)
			}
			if _, bad := sections["injected"]; bad {
				t.Fatal("aws INI allowed [injected] section")
			}

			// 4. docker: valid JSON.
			dockerArt, _ := pack.ArtifactByFormat(FormatDocker)
			var ddoc dockerConfigDoc
			if err := json.Unmarshal(dockerArt.Content, &ddoc); err != nil {
				t.Fatalf("docker_config.json invalid under adversarial input: %v", err)
			}

			// 5. terraform: valid HCL, ZERO unescaped ${ or %{ anywhere in the file!
			tfArt, _ := pack.ArtifactByFormat(FormatTerraform)
			_ = parseStrictTFVars(t, tfArt.Content)
			tfStr := string(tfArt.Content)
			assertNoUnescapedHCLInterpolation(t, tfStr)
			if tc.name == "ini-yaml-hcl-ssh-shell" {
				if !strings.Contains(tfStr, `$${file(\"`) || !strings.Contains(tfStr, `%%{if true}`) {
					t.Fatalf("terraform did not escape ${ / %%{ as expected:\n%s", tfStr)
				}
			}

			// 6. ssh_config: strictly allowlisted directives only (no ProxyCommand line).
			sshArt, _ := pack.ArtifactByFormat(FormatSSHConfig)
			_ = validateSSHConfig(t, sshArt.Content)

			// 7. svg: valid XML, ZERO <script, on*=, javascript:, <foreignObject, <!DOCTYPE.
			svgArt, _ := pack.ArtifactByFormat(FormatSVG)
			_, _ = validateSVGArtifact(t, svgArt.Content)
		})
	}
}

func TestExplicitCampaignIDAndAntiForgeryChannels1To32(t *testing.T) {
	w := mustCompileWorld(t, []byte(customProfileJSON))
	const pinnedCID = "ca0a12345678"
	pack, err := Generate(w, Options{
		Formats:       []string{FormatEnv},
		CampaignID:    pinnedCID,
		CampaignLabel: "pinned-test",
	})
	if err != nil {
		t.Fatalf("Generate pinned CampaignID: %v", err)
	}
	if pack.Manifest.CampaignID != pinnedCID || pack.Artifacts[0].Entry.TokenID != "ht-ca0a1234-0001" {
		t.Fatalf("unexpected pinned campaign/token: cid=%q tid=%q", pack.Manifest.CampaignID, pack.Artifacts[0].Entry.TokenID)
	}

	canaryKey := w.DeriveCanarySigningKey(nil)
	runtimeMaster := scene.DeriveSigningKey(w.Seed(), []byte("runtime-secret-distinct-32-bytes"))
	ew := scene.NewStaticEpochWindow(w.TokenPrefix(), runtimeMaster).WithCanaryKey(w.TokenPrefix(), canaryKey)

	// Channels 1..32 signed with canaryKey MUST be rejected by VerifyAnyTokenWindow.
	for ch := uint8(1); ch <= 32; ch++ {
		forged, _, err := scene.EncodeToken(w.TokenPrefix(), canaryKey, ch, 0, pinnedCID, uint32(ch))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, ok := scene.VerifyAnyTokenWindow(ew, forged); ok {
			t.Fatalf("VerifyAnyTokenWindow accepted forged channel %d signed with canaryKey", ch)
		}
	}
}

func TestOptionValidationRejectsUnsafeInputs(t *testing.T) {
	w := loadDefaultWorld(t)

	if _, err := Generate(nil, Options{}); err == nil {
		t.Fatal("expected error for nil world")
	}

	badBaseURLs := []string{
		"javascript:alert(1)",
		"JAVASCRIPT:void(0)",
		"file:///etc/passwd",
		"data:text/html,<script>",
		"ftp://example.com",
		"https://user:pass@example.com",
		"https://user@example.com",
		"https://example.com\r\nX-Inject: 1",
		"https://example.com\x00/x",
		"https://example.com?q=1",
		"https://example.com#frag",
		"https://example.com/a\"b",
		"https://example.com/${evil}",
		"https://example.com/on=1",
		"https://example.com:99999",
		"https://",
		"http:opaque.example.com",
		"https://bad host.example.com",
		"https://example.com/../etc",
		"https://" + strings.Repeat("a", 260) + ".com",
	}
	for _, u := range badBaseURLs {
		if _, err := Generate(w, Options{BaseURL: u}); err == nil {
			t.Errorf("expected BaseURL %q to be rejected", u)
		}
	}

	goodBaseURLs := []struct {
		in   string
		want string
	}{
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080"},
		{"https://sensor.example.com:8443/", "https://sensor.example.com:8443"},
		{"HTTPS://API.Example.COM/decoy/", "https://api.example.com/decoy"},
	}
	for _, tc := range goodBaseURLs {
		p, err := Generate(w, Options{Formats: []string{FormatSVG}, BaseURL: tc.in})
		if err != nil {
			t.Errorf("expected BaseURL %q to be accepted, got %v", tc.in, err)
			continue
		}
		if p.Manifest.BaseURL != tc.want {
			t.Errorf("BaseURL %q normalized to %q, want %q", tc.in, p.Manifest.BaseURL, tc.want)
		}
	}

	badZones := []string{
		"localhost",
		"127.0.0.1",
		"bad host.com",
		"evil.com\nfoo",
		"https://example.com",
		"..bad.com",
		"-bad.example.com",
		"bad-.example.com",
		strings.Repeat("a", 100) + ".com",
	}
	for _, z := range badZones {
		if _, err := Generate(w, Options{DNSZone: z}); err == nil {
			t.Errorf("expected DNSZone %q to be rejected", z)
		}
	}

	badFormats := []string{"", ",", "env,", ",svg", "pdf", "all,bogus", "env,,svg"}
	for _, f := range badFormats {
		if _, err := ParseFormats(f); err == nil {
			t.Errorf("expected ParseFormats(%q) to fail", f)
		}
	}

	if _, err := Generate(w, Options{ExplicitKey: []byte("too-short")}); err == nil {
		t.Fatal("expected short ExplicitKey error")
	}
	if _, err := Generate(w, Options{ExplicitKey: bytes.Repeat([]byte("k"), MaxKeyBytes+1)}); err == nil {
		t.Fatal("expected oversized ExplicitKey error")
	}
	if _, err := Generate(w, Options{CampaignID: "not-hex-12!!"}); err == nil {
		t.Fatal("expected invalid CampaignID error")
	}
	if _, err := Generate(w, Options{CampaignLabel: strings.Repeat("a", maxCampaignLabelBytes+1)}); err == nil {
		t.Fatal("expected oversized CampaignLabel error")
	}
	if _, err := Generate(w, Options{CampaignLabel: string([]byte{0xff, 0xfe})}); err == nil {
		t.Fatal("expected invalid UTF-8 CampaignLabel error")
	}
}

func TestLoadCanaryKeyFileSecurity(t *testing.T) {
	dir := t.TempDir()
	secret32 := strings.Repeat("a", 32)
	secret128 := strings.Repeat("z", 128)

	// Valid 0600 (32B with trailing newline) and 0400 (128B).
	p32 := filepath.Join(dir, "k32.key")
	if err := os.WriteFile(p32, []byte(secret32+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadCanaryKeyFile(p32)
	if err != nil || string(got) != secret32 {
		t.Fatalf("LoadCanaryKeyFile(0600 32B): got=%q err=%v", string(got), err)
	}

	p128 := filepath.Join(dir, "k128.key")
	if err := os.WriteFile(p128, []byte(secret128), 0400); err != nil {
		t.Fatal(err)
	}
	got, err = LoadCanaryKeyFile(p128)
	if err != nil || string(got) != secret128 {
		t.Fatalf("LoadCanaryKeyFile(0400 128B): got len=%d err=%v", len(got), err)
	}

	// Reject 0644 and 0700 on non-Windows.
	if runtime.GOOS != "windows" {
		for _, mode := range []os.FileMode{0644, 0640, 0604, 0700} {
			p := filepath.Join(dir, "badperm-"+mode.String()+".key")
			if err := os.WriteFile(p, []byte(secret32), mode); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(p, mode)
			_, err := LoadCanaryKeyFile(p)
			if err == nil {
				t.Fatalf("expected mode %o to be rejected", mode)
			}
			if strings.Contains(err.Error(), secret32) {
				t.Fatal("error message leaked secret key")
			}
		}
	}

	// Reject symlink.
	linkPath := filepath.Join(dir, "link.key")
	if err := os.Symlink(p32, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCanaryKeyFile(linkPath); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection, got %v", err)
	}

	// Reject directory, empty path, missing file, short key, oversized key.
	if _, err := LoadCanaryKeyFile(dir); err == nil {
		t.Fatal("expected directory rejection")
	}
	if _, err := LoadCanaryKeyFile(""); err == nil {
		t.Fatal("expected empty path rejection")
	}
	if _, err := LoadCanaryKeyFile(filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("expected missing file error")
	}

	shortPath := filepath.Join(dir, "short.key")
	if err := os.WriteFile(shortPath, []byte("short-secret-value"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCanaryKeyFile(shortPath); err == nil || strings.Contains(err.Error(), "short-secret-value") {
		t.Fatalf("expected short key rejection without leak, got %v", err)
	}

	longPath := filepath.Join(dir, "long.key")
	if err := os.WriteFile(longPath, bytes.Repeat([]byte("x"), 200), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCanaryKeyFile(longPath); err == nil {
		t.Fatal("expected oversized key file rejection")
	}
}

func TestWritePackAtomicAndSymlinkRefusal(t *testing.T) {
	w := mustCompileWorld(t, []byte(customProfileJSON))
	explicitKey := []byte("super-secret-canary-hmac-key-do-not-write-to-disk")
	pack, err := Generate(w, Options{
		CampaignLabel: "write-pack-test",
		ExplicitKey:   explicitKey,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Atomic write into a new nested directory.
	baseDir := t.TempDir()
	outDir := filepath.Join(baseDir, "nested", "canaries")
	if err := WritePack(outDir, pack); err != nil {
		t.Fatalf("WritePack: %v", err)
	}

	// Verify all 7 files + canary-manifest.json exist, have 0644 perms, exact bytes, zero key leak, zero leftover .tmp.
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 8 {
		t.Fatalf("expected 8 files (7 artifacts + manifest), got %d", len(entries))
	}
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), ".canary-") {
			t.Fatalf("leftover temp file found: %s", ent.Name())
		}
		full := filepath.Join(outDir, ent.Name())
		fi, err := os.Lstat(full)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0644 {
			t.Fatalf("%s perm=%o want 0644", ent.Name(), fi.Mode().Perm())
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, explicitKey) {
			t.Fatalf("file %s leaked ExplicitKey!", ent.Name())
		}
	}

	manifestRaw, err := os.ReadFile(filepath.Join(outDir, ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	var decoded Manifest
	if err := json.Unmarshal(manifestRaw, &decoded); err != nil {
		t.Fatalf("decode written manifest: %v", err)
	}
	if decoded.SchemaVersion != SchemaVersion || decoded.Version != Version || len(decoded.Artifacts) != 7 {
		t.Fatalf("unexpected written manifest: %+v", decoded)
	}
	for _, art := range pack.Artifacts {
		diskBytes, err := os.ReadFile(filepath.Join(outDir, art.Entry.Filename))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(diskBytes, art.Content) {
			t.Fatalf("written %s bytes differ from pack", art.Entry.Filename)
		}
	}

	// Re-writing over existing regular files succeeds atomically.
	if err := WritePack(outDir, pack); err != nil {
		t.Fatalf("WritePack overwrite regular files: %v", err)
	}

	// 2. Refuse symlink output directory.
	realDir := filepath.Join(baseDir, "real")
	if err := os.MkdirAll(realDir, 0755); err != nil {
		t.Fatal(err)
	}
	symDir := filepath.Join(baseDir, "symdir")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatal(err)
	}
	if err := WritePack(symDir, pack); err == nil {
		t.Fatal("expected WritePack to refuse symlink output directory")
	}
	if err := WritePack(filepath.Join(symDir, "child"), pack); err == nil {
		t.Fatal("expected WritePack to refuse symlink parent directory")
	}

	// 3. Refuse existing symlink destination artifact.
	targetDir := filepath.Join(baseDir, "has-symlink-file")
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(baseDir, "victim.txt")
	if err := os.WriteFile(victim, []byte("DO-NOT-TOUCH"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(targetDir, "kubeconfig.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := WritePack(targetDir, pack); err == nil {
		t.Fatal("expected WritePack to refuse symlink target artifact")
	}
	victimAfter, err := os.ReadFile(victim)
	if err != nil || string(victimAfter) != "DO-NOT-TOUCH" {
		t.Fatal("symlink target victim was modified!")
	}

	// 4. Refuse existing symlink canary-manifest.json.
	manifestSymDir := filepath.Join(baseDir, "has-symlink-manifest")
	if err := os.MkdirAll(manifestSymDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(manifestSymDir, ManifestFile)); err != nil {
		t.Fatal(err)
	}
	if err := WritePack(manifestSymDir, pack); err == nil {
		t.Fatal("expected WritePack to refuse symlink canary-manifest.json")
	}

	// 5. Refuse nil pack / empty dir / non-directory file path.
	if err := WritePack("", pack); err == nil {
		t.Fatal("expected error on empty dir")
	}
	if err := WritePack(outDir, nil); err == nil {
		t.Fatal("expected error on nil pack")
	}
	if err := WritePack(victim, pack); err == nil {
		t.Fatal("expected error when output dir is a regular file")
	}

	// Smoke-test FormatText & ArtifactByFormat(unknown).
	txt := pack.FormatText()
	if !strings.Contains(txt, SchemaVersion) || !strings.Contains(txt, "architecture-canary.svg") || strings.Contains(txt, string(explicitKey)) {
		t.Fatalf("unexpected FormatText output:\n%s", txt)
	}
	if _, ok := pack.ArtifactByFormat("nonexistent"); ok {
		t.Fatal("expected ArtifactByFormat(nonexistent) == false")
	}
}

// --- Strict Format Validators for Tests ---

func parseEnvFile(t *testing.T, data []byte) map[string]string {
	t.Helper()
	out := make(map[string]string)
	for i, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || k == "" {
			t.Fatalf(".env.production line %d invalid: %q", i+1, line)
		}
		for j := 0; j < len(k); j++ {
			c := k[j]
			if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
				t.Fatalf(".env.production line %d invalid key %q", i+1, k)
			}
		}
		out[k] = v
	}
	return out
}

func validateKubeconfigYAML(t *testing.T, data []byte) string {
	t.Helper()
	allowedTop := map[string]bool{
		"apiVersion": true, "kind": true, "preferences": true,
		"clusters": true, "contexts": true, "current-context": true, "users": true,
	}
	var token string
	seenTop := map[string]bool{}
	for i, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.ContainsRune(line, '\r') {
			t.Fatalf("kubeconfig line %d contains CR", i+1)
		}
		if line[0] != ' ' {
			k, _, ok := strings.Cut(line, ":")
			if !ok || !allowedTop[k] {
				t.Fatalf("kubeconfig line %d unexpected top-level key: %q", i+1, line)
			}
			seenTop[k] = true
		}
		trimmed := strings.TrimSpace(line)
		// Validate every double-quoted scalar has balanced, properly escaped quotes.
		if _, val, ok := strings.Cut(trimmed, ": "); ok && strings.HasPrefix(val, `"`) {
			assertBalancedYAMLQuoted(t, i+1, val)
			if strings.HasPrefix(trimmed, "token: ") {
				token = strings.Trim(val, `"`)
			}
		} else if strings.HasPrefix(trimmed, `- "`) {
			assertBalancedYAMLQuoted(t, i+1, strings.TrimPrefix(trimmed, "- "))
		}
	}
	for k := range allowedTop {
		if !seenTop[k] {
			t.Fatalf("kubeconfig missing required top-level key %q", k)
		}
	}
	if token == "" {
		t.Fatal("kubeconfig missing user token")
	}
	return token
}

func assertBalancedYAMLQuoted(t *testing.T, lineNum int, s string) {
	t.Helper()
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		t.Fatalf("YAML line %d improperly quoted: %q", lineNum, s)
	}
	escaped := false
	for i := 1; i < len(s)-1; i++ {
		if escaped {
			escaped = false
			continue
		}
		if s[i] == '\\' {
			escaped = true
			continue
		}
		if s[i] == '"' {
			t.Fatalf("YAML line %d has unescaped quote in %q", lineNum, s)
		}
	}
	if escaped {
		t.Fatalf("YAML line %d has trailing dangling backslash in %q", lineNum, s)
	}
}

func parseStrictINI(t *testing.T, data []byte) map[string]map[string]string {
	t.Helper()
	if bytes.ContainsRune(data, '\r') {
		t.Fatal("INI contains CR/CRLF")
	}
	for _, b := range data {
		if (b < 0x20 && b != '\n') || b == 0x7f {
			t.Fatalf("INI contains control byte 0x%02x", b)
		}
	}
	sections := make(map[string]map[string]string)
	cur := ""
	for i, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			cur = line[1 : len(line)-1]
			if _, ok := sections[cur]; !ok {
				sections[cur] = make(map[string]string)
			}
			continue
		}
		if cur == "" {
			t.Fatalf("INI line %d outside section: %q", i+1, line)
		}
		k, v, ok := strings.Cut(line, " = ")
		if !ok || k == "" {
			t.Fatalf("INI line %d invalid assignment: %q", i+1, line)
		}
		sections[cur][k] = v
	}
	return sections
}

func parseStrictTFVars(t *testing.T, data []byte) map[string]string {
	t.Helper()
	out := make(map[string]string)
	for i, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, " = ")
		if !ok {
			t.Fatalf("terraform.tfvars line %d invalid: %q", i+1, line)
		}
		k = strings.TrimSpace(k)
		assertBalancedYAMLQuoted(t, i+1, v)
		out[k] = v[1 : len(v)-1]
	}
	return out
}

func assertNoUnescapedHCLInterpolation(t *testing.T, s string) {
	t.Helper()
	for i := 0; i+1 < len(s); i++ {
		if (s[i] == '$' || s[i] == '%') && s[i+1] == '{' {
			if i == 0 || s[i-1] != s[i] {
				t.Fatalf("unescaped HCL sequence %q at offset %d in:\n%s", s[i:i+2], i, s)
			}
		}
	}
}

func validateSSHConfig(t *testing.T, data []byte) map[string]string {
	t.Helper()
	if bytes.ContainsRune(data, '\r') {
		t.Fatal("ssh_config contains CR")
	}
	allowed := map[string]bool{
		"Host": true, "HostName": true, "Port": true, "User": true,
		"IdentityFile": true, "IdentitiesOnly": true,
		"ServerAliveInterval": true, "ServerAliveCountMax": true,
		"ProxyJump": true, "SetEnv": true,
	}
	envs := make(map[string]string)
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 || !allowed[fields[0]] {
			t.Fatalf("ssh_config line %d has disallowed directive: %q", i+1, line)
		}
		if fields[0] == "SetEnv" {
			k, v, ok := strings.Cut(fields[1], "=")
			if !ok {
				t.Fatalf("ssh_config line %d malformed SetEnv: %q", i+1, line)
			}
			envs[k] = v
		}
	}
	return envs
}

func validateSVGArtifact(t *testing.T, data []byte) (rawTok, apiKey string) {
	t.Helper()
	if err := validateSVGXML(data); err != nil {
		t.Fatalf("validateSVGXML: %v", err)
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	var curElem string
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("xml.NewDecoder: %v", err)
		}
		switch el := tok.(type) {
		case xml.StartElement:
			curElem = el.Name.Local
		case xml.EndElement:
			curElem = ""
		case xml.CharData:
			switch curElem {
			case "bootstrap-token":
				rawTok = strings.TrimSpace(string(el))
			case "api-key":
				apiKey = strings.TrimSpace(string(el))
			}
		}
	}
	if rawTok == "" || apiKey == "" {
		t.Fatalf("SVG missing metadata tokens: raw=%q api=%q", rawTok, apiKey)
	}
	return rawTok, apiKey
}
